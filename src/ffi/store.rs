use std::{
    collections::BTreeMap,
    ffi::CString,
    future::{poll_fn, Future},
    ops::{Deref, DerefMut},
    os::raw::c_char,
    pin::pin,
    ptr,
    str::FromStr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, LazyLock,
    },
    task::Poll,
};

use askar_storage::backend::OrderBy;
use async_lock::{Mutex as TryMutex, MutexGuardArc as TryMutexGuard, RwLock};
use event_listener::Event;
use ffi_support::{rust_string_to_c, ByteBuffer, FfiStr};

use super::{
    error::set_last_error,
    key::LocalKeyHandle,
    result_list::{
        EntryListHandle, FfiEntryList, FfiKeyEntryList, KeyEntryListHandle, StringListHandle,
    },
    tags::EntryTagSet,
    CallbackId, EnsureCallback, ErrorCode, ResourceHandle,
};
use crate::{
    entry::{Entry, EntryOperation, Scan, TagFilter},
    error::Error,
    ffi::result_list::{FfiHandleList, FfiStringList},
    future::spawn_ok,
    store::{PassKey, Session, Store, StoreKeyMethod},
};

new_sequence_handle!(StoreHandle, FFI_STORE_COUNTER);
new_sequence_handle!(SessionHandle, FFI_SESSION_COUNTER);
new_sequence_handle!(ScanHandle, FFI_SCAN_COUNTER);

static FFI_STORES: LazyLock<RwLock<BTreeMap<StoreHandle, Store>>> =
    LazyLock::new(|| RwLock::new(BTreeMap::new()));
static FFI_SESSIONS: LazyLock<StoreResourceMap<SessionHandle, Session>> =
    LazyLock::new(StoreResourceMap::new);
static FFI_SCANS: LazyLock<StoreResourceMap<ScanHandle, Scan<'static, Entry>>> =
    LazyLock::new(StoreResourceMap::new);

impl StoreHandle {
    pub async fn create(value: Store) -> Self {
        let handle = Self::next();
        let mut repo = FFI_STORES.write().await;
        repo.insert(handle, value);
        handle
    }

    pub async fn load(&self) -> Result<Store, Error> {
        FFI_STORES
            .read()
            .await
            .get(self)
            .cloned()
            .ok_or_else(|| err_msg!("Invalid store handle"))
    }

    pub async fn remove(&self) -> Result<Store, Error> {
        FFI_STORES
            .write()
            .await
            .remove(self)
            .ok_or_else(|| err_msg!("Invalid store handle"))
    }

    pub async fn replace(&self, store: Store) {
        FFI_STORES.write().await.insert(*self, store);
    }
}

/// Used to interrupt operations on a resource which are waiting on a store backend
/// that may never respond, such as a database connection which has silently died.
#[derive(Default)]
struct CancelToken {
    cancelled: AtomicBool,
    interrupted: AtomicBool,
    event: Event,
}

impl CancelToken {
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
        self.event.notify(usize::MAX);
    }

    /// Check whether an operation was abandoned part way through due to cancellation
    fn interrupted(&self) -> bool {
        self.interrupted.load(Ordering::SeqCst)
    }

    async fn cancelled(&self) {
        loop {
            if self.cancelled.load(Ordering::SeqCst) {
                return;
            }
            let listener = self.event.listen();
            if self.cancelled.load(Ordering::SeqCst) {
                return;
            }
            listener.await;
        }
    }

    /// Run a future until it completes or the token is cancelled. In the latter case
    /// the future is dropped, which releases any locks or connections it holds.
    async fn run<F: Future>(&self, fut: F) -> Result<F::Output, Error> {
        let mut fut = pin!(fut);
        let mut cancelled = pin!(self.cancelled());
        poll_fn(|cx| {
            if let Poll::Ready(result) = fut.as_mut().poll(cx) {
                return Poll::Ready(Ok(result));
            }
            if cancelled.as_mut().poll(cx).is_ready() {
                self.interrupted.store(true, Ordering::SeqCst);
                return Poll::Ready(Err(err_msg!(
                    Custom,
                    "Operation cancelled: resource is closing"
                )));
            }
            Poll::Pending
        })
        .await
    }
}

struct ResourceEntry<V> {
    store: StoreHandle,
    cancel: Arc<CancelToken>,
    // the value is only `None` once it has been taken by `remove`
    value: Arc<TryMutex<Option<V>>>,
}

/// An exclusive borrow of a resource
struct ResourceGuard<V>(TryMutexGuard<Option<V>>);

impl<V> Deref for ResourceGuard<V> {
    type Target = V;

    fn deref(&self) -> &V {
        self.0.as_ref().expect("Resource has been removed")
    }
}

impl<V> DerefMut for ResourceGuard<V> {
    fn deref_mut(&mut self) -> &mut V {
        self.0.as_mut().expect("Resource has been removed")
    }
}

struct StoreResourceMap<K, V> {
    map: RwLock<BTreeMap<K, ResourceEntry<V>>>,
}

impl<K, V> StoreResourceMap<K, V>
where
    K: ResourceHandle,
{
    pub fn new() -> Self {
        Self {
            map: RwLock::new(BTreeMap::new()),
        }
    }

    pub async fn insert(&self, store: StoreHandle, value: V) -> K {
        let handle = K::next();
        let mut map = self.map.write().await;
        map.insert(
            handle,
            ResourceEntry {
                store,
                cancel: Arc::new(CancelToken::default()),
                value: Arc::new(TryMutex::new(Some(value))),
            },
        );
        handle
    }

    /// Remove a resource, interrupting any operations which are in progress or
    /// waiting on it. Returns the resource, and whether any operation was interrupted.
    pub async fn remove(&self, handle: K) -> Option<Result<(V, bool), Error>> {
        let entry = self.map.write().await.remove(&handle)?;
        // new operations can no longer find the resource, and existing ones
        // drop their lock on it once cancelled
        entry.cancel.cancel();
        let value = entry.value.lock().await.take();
        Some(
            value
                .map(|value| (value, entry.cancel.interrupted()))
                .ok_or_else(|| err_msg!("Resource handle already removed")),
        )
    }

    pub async fn borrow(&self, handle: K) -> Result<ResourceGuard<V>, Error> {
        let value = self
            .map
            .read()
            .await
            .get(&handle)
            .ok_or_else(|| err_msg!("Invalid resource handle"))?
            .value
            .clone();
        let guard = value.lock_arc().await;
        if guard.is_none() {
            return Err(err_msg!("Invalid resource handle"));
        }
        Ok(ResourceGuard(guard))
    }

    /// Run an operation on a resource, abandoning it if the resource is removed
    /// while the operation is in progress (including while waiting to borrow it).
    pub async fn cancellable<F: Future>(&self, handle: K, fut: F) -> Result<F::Output, Error> {
        let cancel = self
            .map
            .read()
            .await
            .get(&handle)
            .ok_or_else(|| err_msg!("Invalid resource handle"))?
            .cancel
            .clone();
        cancel.run(fut).await
    }

    pub async fn remove_all(&self, store: StoreHandle) -> Result<(), Error> {
        let mut guard = self.map.write().await;
        guard.retain(|_, entry| {
            if entry.store == store {
                entry.cancel.cancel();
                false
            } else {
                true
            }
        });
        Ok(())
    }

    pub async fn keys(&self, store: StoreHandle) -> Result<Vec<K>, Error> {
        Ok(self
            .map
            .read()
            .await
            .iter()
            .filter(|(_, entry)| store == entry.store)
            .map(|(k, _)| *k)
            .collect())
    }
}

#[no_mangle]
pub extern "C" fn askar_store_generate_raw_key(
    seed: ByteBuffer,
    out: *mut *const c_char,
) -> ErrorCode {
    catch_err! {
        trace!("Create raw store key");
        let seed = match seed.as_slice() {
            &[] => None,
            s => Some(s)
        };
        let key = Store::new_raw_key(seed)?;
        unsafe { *out = rust_string_to_c(key.to_string()); }
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_provision(
    spec_uri: FfiStr<'_>,
    key_method: FfiStr<'_>,
    pass_key: FfiStr<'_>,
    profile: FfiStr<'_>,
    recreate: i8,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, handle: StoreHandle)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Provision store");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let spec_uri = spec_uri.into_opt_string().ok_or_else(|| err_msg!("No provision spec URI provided"))?;
        let key_method = match key_method.as_opt_str() {
            Some(method) => StoreKeyMethod::parse_uri(method)?,
            None => StoreKeyMethod::default()
        };
        let pass_key = PassKey::from(pass_key.as_opt_str()).into_owned();
        let profile = profile.into_opt_string();
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(sid) => {
                    debug!("Provisioned store {}", sid);
                    cb(cb_id, ErrorCode::Success, sid)
                }
                Err(err) => cb(cb_id, set_last_error(Some(err)), StoreHandle::invalid()),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = Store::provision(
                    spec_uri.as_str(),
                    key_method,
                    pass_key,
                    profile,
                    recreate != 0
                ).await?;
                Ok(StoreHandle::create(store).await)
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_open(
    spec_uri: FfiStr<'_>,
    key_method: FfiStr<'_>,
    pass_key: FfiStr<'_>,
    profile: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, handle: StoreHandle)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Open store");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let spec_uri = spec_uri.into_opt_string().ok_or_else(|| err_msg!("No store URI provided"))?;
        let key_method = match key_method.as_opt_str() {
            Some(method) => Some(StoreKeyMethod::parse_uri(method)?),
            None => None
        };
        let pass_key = PassKey::from(pass_key.as_opt_str()).into_owned();
        let profile = profile.into_opt_string();
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(sid) => {
                    debug!("Opened store {}", sid);
                    cb(cb_id, ErrorCode::Success, sid)
                }
                Err(err) => cb(cb_id, set_last_error(Some(err)), StoreHandle::invalid()),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = Store::open (
                spec_uri.as_str(),
                    key_method,
                    pass_key,
                    profile
                ).await?;
                Ok(StoreHandle::create(store).await)
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_remove(
    spec_uri: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, i8)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Remove store");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let spec_uri = spec_uri.into_opt_string().ok_or_else(|| err_msg!("No store URI provided"))?;
        let cb = EnsureCallback::new(move |result: Result<bool,Error>|
            match result {
                Ok(removed) => cb(cb_id, ErrorCode::Success, removed as i8),
                Err(err) => cb(cb_id, set_last_error(Some(err)), 0),
            }
        );
        spawn_ok(async move {
            let result = Store::remove(spec_uri.as_str()).await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_create_profile(
    handle: StoreHandle,
    profile: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, result_p: *const c_char)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Create profile");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let profile = profile.into_opt_string();
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(name) => cb(cb_id, ErrorCode::Success, rust_string_to_c(name)),
                Err(err) => cb(cb_id, set_last_error(Some(err)), ptr::null()),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = handle.load().await?;
                let name = store.create_profile(profile).await?;
                Ok(name)
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_get_profile_name(
    handle: StoreHandle,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, name: *const c_char)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Get profile name");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(name) => cb(cb_id, ErrorCode::Success, rust_string_to_c(name)),
                Err(err) => cb(cb_id, set_last_error(Some(err)), ptr::null_mut()),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = handle.load().await?;
                Ok(store.get_active_profile())
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_list_profiles(
    handle: StoreHandle,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, results: StringListHandle)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("List profiles");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(rows) => {
                    let res = StringListHandle::create(FfiStringList::from(rows));
                    cb(cb_id, ErrorCode::Success, res)
                },
                Err(err) => cb(cb_id, set_last_error(Some(err)), StringListHandle::invalid()),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = handle.load().await?;
                let rows = store.list_profiles().await?;
                Ok(rows)
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_remove_profile(
    handle: StoreHandle,
    profile: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, removed: i8)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Remove profile");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let profile = profile.into_opt_string().ok_or_else(|| err_msg!("Profile name not provided"))?;
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(removed) => cb(cb_id, ErrorCode::Success, removed as i8),
                Err(err) => cb(cb_id, set_last_error(Some(err)), 0),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = handle.load().await?;
                store.remove_profile(profile).await
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_get_default_profile(
    handle: StoreHandle,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, profile: *const c_char)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Get default profile");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let cb = EnsureCallback::new(move |result: Result<String, Error>|
            match result {
                Ok(name) => cb(cb_id, ErrorCode::Success,
                    CString::new(name.as_str()).unwrap().into_raw() as *const c_char),
                Err(err) => cb(cb_id, set_last_error(Some(err)), ptr::null()),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = handle.load().await?;
                store.get_default_profile().await
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_set_default_profile(
    handle: StoreHandle,
    profile: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Set default profile");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let profile = profile.into_opt_string().ok_or_else(|| err_msg!("Profile name not provided"))?;
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(_) => cb(cb_id, ErrorCode::Success),
                Err(err) => cb(cb_id, set_last_error(Some(err))),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = handle.load().await?;
                store.set_default_profile(profile).await
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_rename_profile(
    handle: StoreHandle,
    from_profile: FfiStr<'_>,
    to_profile: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, renamed: i8)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Rename profile");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let from_profile = from_profile.into_opt_string().ok_or_else(|| err_msg!("Old profile name not provided"))?;
        let to_profile = to_profile.into_opt_string().ok_or_else(|| err_msg!("New profile name not provided"))?;
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(renamed) => cb(cb_id, ErrorCode::Success, renamed as i8),
                Err(err) => cb(cb_id, set_last_error(Some(err)), 0),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = handle.load().await?;
                store.rename_profile(from_profile, to_profile).await
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_rekey(
    handle: StoreHandle,
    key_method: FfiStr<'_>,
    pass_key: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Re-key store");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let key_method = match key_method.as_opt_str() {
            Some(method) => StoreKeyMethod::parse_uri(method)?,
            None => StoreKeyMethod::default()
        };
        let pass_key = PassKey::from(pass_key.as_opt_str()).into_owned();
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(_) => cb(cb_id, ErrorCode::Success),
                Err(err) => cb(cb_id, set_last_error(Some(err))),
            }
        );
        spawn_ok(async move {
            let result = async {
                let mut store = handle.remove().await?;
                let result = store.rekey(key_method, pass_key.as_ref()).await;
                handle.replace(store).await;
                result
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_set_database_password(
    handle: StoreHandle,
    password: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Set database password");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let password = password.into_opt_string().ok_or_else(|| err_msg!("Database password not provided"))?;
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(_) => cb(cb_id, ErrorCode::Success),
                Err(err) => cb(cb_id, set_last_error(Some(err))),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = handle.load().await?;
                store.set_database_password(&password)
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_copy(
    handle: StoreHandle,
    target_uri: FfiStr<'_>,
    key_method: FfiStr<'_>,
    pass_key: FfiStr<'_>,
    recreate: i8,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, handle: StoreHandle)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Copy store");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let target_uri = target_uri.into_opt_string().ok_or_else(|| err_msg!("No target URI provided"))?;
        let key_method = match key_method.as_opt_str() {
            Some(method) => StoreKeyMethod::parse_uri(method)?,
            None => StoreKeyMethod::default()
        };
        let pass_key = PassKey::from(pass_key.as_opt_str()).into_owned();
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(handle) => cb(cb_id, ErrorCode::Success, handle),
                Err(err) => cb(cb_id, set_last_error(Some(err)), StoreHandle::invalid()),
            }
        );
        spawn_ok(async move {
            let result = async move {
                let store = handle.load().await?;
                let copied = store.copy_to(target_uri.as_str(), key_method, pass_key.as_ref(), recreate != 0).await?;
                debug!("Copied store {}", handle);
                Ok(StoreHandle::create(copied).await)
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_copy_profile(
    from_handle: StoreHandle,
    to_handle: StoreHandle,
    from_profile: FfiStr<'_>,
    to_profile: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Copy profile");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let from_profile = from_profile.into_opt_string().ok_or_else(|| err_msg!("Profile name not provided"))?;
        let to_profile = to_profile.into_opt_string().unwrap_or_else(|| from_profile.clone());
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(()) => cb(cb_id, ErrorCode::Success),
                Err(err) => cb(cb_id, set_last_error(Some(err))),
            }
        );
        spawn_ok(async move {
            let result = async move {
                let from_store = from_handle.load().await?;
                let to_store = to_handle.load().await?;
                from_store.copy_profile_to(&to_store, &from_profile, &to_profile).await?;
                debug!("Copied profile {}/{} to {}/{}", from_handle, from_profile, to_handle, to_profile);
                Ok(())
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_close(
    handle: StoreHandle,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Close store");
        let cb = cb.map(|cb| {
            EnsureCallback::new(move |result|
                match result {
                    Ok(_) => cb(cb_id, ErrorCode::Success),
                    Err(err) => cb(cb_id, set_last_error(Some(err))),
                }
            )
        });
        spawn_ok(async move {
            let result = async {
                let store = handle.remove().await?;
                // remove any leftover sessions and scans associated with this store,
                // to avoid blocking unnecessarily due to handles that simply haven't
                // been dropped yet (this will invalidate associated handles)
                FFI_SESSIONS.remove_all(handle).await?;
                FFI_SCANS.remove_all(handle).await?;
                store.close().await?;
                debug!("Closed store {}", handle);
                Ok(())
            }.await;
            if let Some(cb) = cb {
                cb.resolve(result);
            }
            else if let Err(err) = result {
                error!("{}", err);
            }
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_scan_start(
    handle: StoreHandle,
    profile: FfiStr<'_>,
    category: FfiStr<'_>,
    tag_filter: FfiStr<'_>,
    offset: i64,
    limit: i64,
    order_by: FfiStr<'_>,
    descending: i8,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, handle: ScanHandle)>,
    cb_id: CallbackId,
) -> ErrorCode {
    let order_by_str = order_by.as_opt_str().map(|s| s.to_lowercase());
    let order_by = match order_by_str.as_deref() {
        Some("id") => Some(OrderBy::Id),
        Some(_) => return ErrorCode::Unsupported,
        None => None,
    };
    let descending = descending != 0; // Convert to bool

    catch_err! {
        trace!("Scan store start");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let profile = profile.into_opt_string();
        let category = category.into_opt_string();
        let tag_filter = tag_filter.as_opt_str().map(TagFilter::from_str).transpose()?;
        let cb = EnsureCallback::new(move |result: Result<ScanHandle,Error>|
            match result {
                Ok(scan_handle) => {
                    debug!("Started scan {} on store {}", scan_handle, handle);
                    cb(cb_id, ErrorCode::Success, scan_handle)
                }
                Err(err) => cb(cb_id, set_last_error(Some(err)), ScanHandle::invalid()),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = handle.load().await?;
                let scan = store.scan(profile, category, tag_filter, Some(offset), if limit < 0 { None }else {Some(limit)}, order_by, descending).await?;
                Ok(FFI_SCANS.insert(handle, scan).await)
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_scan_next(
    handle: ScanHandle,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, results: EntryListHandle)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Scan store next");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let cb = EnsureCallback::new(move |result: Result<Option<Vec<Entry>>,Error>|
            match result {
                Ok(Some(entries)) => {
                    let results = EntryListHandle::create(FfiEntryList::from(entries));
                    cb(cb_id, ErrorCode::Success, results)
                },
                Ok(None) => cb(cb_id, ErrorCode::Success, EntryListHandle::invalid()),
                Err(err) => cb(cb_id, set_last_error(Some(err)), EntryListHandle::invalid()),
            }
        );
        spawn_ok(async move {
            let result = FFI_SCANS.cancellable(handle, async {
                let mut scan = FFI_SCANS.borrow(handle).await?;
                let entries = scan.fetch_next().await?;
                Ok(entries)
            }).await.and_then(|res| res);
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_scan_free(handle: ScanHandle) -> ErrorCode {
    catch_err! {
        trace!("Close scan");
        spawn_ok(async move {
            // the Scan may have been removed due to the Store being closed
            if let Some(scan) = FFI_SCANS.remove(handle).await {
                scan.ok();
                debug!("Closed scan {}", handle);
            } else {
                debug!("Scan not found for closing: {}", handle);
            }
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_start(
    handle: StoreHandle,
    profile: FfiStr<'_>,
    as_transaction: i8,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, handle: SessionHandle)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Session start");
        let profile = profile.into_opt_string();
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let cb = EnsureCallback::new(move |result: Result<SessionHandle,Error>|
            match result {
                Ok(sess_handle) => {
                    debug!("Started session {} on store {} (txn: {})", sess_handle, handle, as_transaction != 0);
                    cb(cb_id, ErrorCode::Success, sess_handle)
                }
                Err(err) => cb(cb_id, set_last_error(Some(err)), SessionHandle::invalid()),
            }
        );
        spawn_ok(async move {
            let result = async {
                let store = handle.load().await?;
                let session = if as_transaction == 0 {
                    store.session(profile).await?
                } else {
                    store.transaction(profile).await?
                };
                Ok(FFI_SESSIONS.insert(handle, session).await)
            }.await;
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_count(
    handle: SessionHandle,
    category: FfiStr<'_>,
    tag_filter: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, count: i64)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Count from store");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let category = category.into_opt_string();
        let tag_filter = tag_filter.as_opt_str().map(TagFilter::from_str).transpose()?;
        let cb = EnsureCallback::new(move |result: Result<i64,Error>|
            match result {
                Ok(count) => cb(cb_id, ErrorCode::Success, count),
                Err(err) => cb(cb_id, set_last_error(Some(err)), 0),
            }
        );
        spawn_ok(async move {
            let result = FFI_SESSIONS.cancellable(handle, async {
                let mut session = FFI_SESSIONS.borrow(handle).await?;
                session.count(category.as_deref(), tag_filter).await
            }).await.and_then(|res| res);
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_fetch(
    handle: SessionHandle,
    category: FfiStr<'_>,
    name: FfiStr<'_>,
    for_update: i8,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, results: EntryListHandle)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Fetch from store");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let category = category.into_opt_string().ok_or_else(|| err_msg!("Category not provided"))?;
        let name = name.into_opt_string().ok_or_else(|| err_msg!("Name not provided"))?;
        let cb = EnsureCallback::new(move |result: Result<Option<Entry>,Error>|
            match result {
                Ok(Some(entry)) => {
                    let results = EntryListHandle::create(FfiEntryList::from(entry));
                    cb(cb_id, ErrorCode::Success, results)
                },
                Ok(None) => cb(cb_id, ErrorCode::Success, EntryListHandle::invalid()),
                Err(err) => cb(cb_id, set_last_error(Some(err)), EntryListHandle::invalid()),
            }
        );
        spawn_ok(async move {
            let result = FFI_SESSIONS.cancellable(handle, async {
                let mut session = FFI_SESSIONS.borrow(handle).await?;
                session.fetch(&category, &name, for_update != 0).await
            }).await.and_then(|res| res);
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_fetch_all(
    handle: SessionHandle,
    category: FfiStr<'_>,
    tag_filter: FfiStr<'_>,
    limit: i64,
    order_by: FfiStr<'_>,
    descending: i8,
    for_update: i8,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, results: EntryListHandle)>,
    cb_id: CallbackId,
) -> ErrorCode {
    let order_by_str = order_by.as_opt_str().map(|s| s.to_lowercase());
    let order_by = match order_by_str.as_deref() {
        Some("id") => Some(OrderBy::Id),
        Some(_) => return ErrorCode::Unsupported,
        None => None,
    };
    let descending = descending != 0; // Convert to bool

    catch_err! {
        trace!("Count from store");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let category = category.into_opt_string();
        let tag_filter = tag_filter.as_opt_str().map(TagFilter::from_str).transpose()?;
        let limit = if limit < 0 { None } else {Some(limit)};
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(rows) => {
                    let results = EntryListHandle::create(FfiEntryList::from(rows));
                    cb(cb_id, ErrorCode::Success, results)
                }
                Err(err) => cb(cb_id, set_last_error(Some(err)), EntryListHandle::invalid()),
            }
        );
        spawn_ok(async move {
            let result = FFI_SESSIONS.cancellable(handle, async {
                let mut session = FFI_SESSIONS.borrow(handle).await?;
                session.fetch_all(category.as_deref(), tag_filter, limit, order_by, descending, for_update != 0).await
            }).await.and_then(|res| res);
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_remove_all(
    handle: SessionHandle,
    category: FfiStr<'_>,
    tag_filter: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, removed: i64)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Count from store");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let category = category.into_opt_string();
        let tag_filter = tag_filter.as_opt_str().map(TagFilter::from_str).transpose()?;
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(removed) => {
                    cb(cb_id, ErrorCode::Success, removed)
                }
                Err(err) => cb(cb_id, set_last_error(Some(err)), 0),
            }
        );
        spawn_ok(async move {
            let result = FFI_SESSIONS.cancellable(handle, async {
                let mut session = FFI_SESSIONS.borrow(handle).await?;
                session.remove_all(category.as_deref(), tag_filter).await
            }).await.and_then(|res| res);
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_update(
    handle: SessionHandle,
    operation: i8,
    category: FfiStr<'_>,
    name: FfiStr<'_>,
    value: ByteBuffer,
    tags: FfiStr<'_>,
    expiry_ms: i64,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Update store");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let operation = match operation {
            0 => EntryOperation::Insert,
            1 => EntryOperation::Replace,
            2 => EntryOperation::Remove,
            _ => return Err(err_msg!("Invalid update operation"))
        };
        let category = category.into_opt_string().ok_or_else(|| err_msg!("Entry category not provided"))?;
        let name = name.into_opt_string().ok_or_else(|| err_msg!("Entry name not provided"))?;
        let value = value.as_slice().to_vec();
        let tags = if let Some(tags) = tags.as_opt_str() {
            Some(
                serde_json::from_str::<EntryTagSet<'static>>(tags)
                    .map_err(err_map!("Error decoding tags"))?
                    .into_vec(),
            )
        } else {
            None
        };
        let expiry_ms = if expiry_ms < 0 {
            None
        } else {
            Some(expiry_ms)
        };
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(_) => cb(cb_id, ErrorCode::Success),
                Err(err) => cb(cb_id, set_last_error(Some(err))),
            }
        );
        spawn_ok(async move {
            let result = FFI_SESSIONS.cancellable(handle, async {
                let mut session = FFI_SESSIONS.borrow(handle).await?;
                session.update(operation, &category, &name, Some(value.as_slice()), tags.as_deref(), expiry_ms).await
            }).await.and_then(|res| res);
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_insert_key(
    handle: SessionHandle,
    key_handle: LocalKeyHandle,
    name: FfiStr<'_>,
    metadata: FfiStr<'_>,
    tags: FfiStr<'_>,
    expiry_ms: i64,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Insert key");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let key = key_handle.load()?;
        let name = name.into_opt_string().ok_or_else(|| err_msg!("No key name provided"))?;
        let metadata = metadata.into_opt_string();
        let tags = if let Some(tags) = tags.as_opt_str() {
            Some(
                serde_json::from_str::<EntryTagSet<'static>>(tags)
                    .map_err(err_map!("Error decoding tags"))?
                    .into_vec(),
            )
        } else {
            None
        };
        let expiry_ms = if expiry_ms < 0 {
            None
        } else {
            Some(expiry_ms)
        };
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(_) => {
                    cb(cb_id, ErrorCode::Success)
                }
                Err(err) => cb(cb_id, set_last_error(Some(err))),
            }
        );

        spawn_ok(async move {
            let result = FFI_SESSIONS.cancellable(handle, async {
                let mut session = FFI_SESSIONS.borrow(handle).await?;
                session.insert_key(
                    name.as_str(),
                    &key,
                    metadata.as_deref(),
                    None,
                    tags.as_deref(),
                    expiry_ms,
                ).await
            }).await.and_then(|res| res);
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_fetch_key(
    handle: SessionHandle,
    name: FfiStr<'_>,
    for_update: i8,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, results: KeyEntryListHandle)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Fetch key");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let name = name.into_opt_string().ok_or_else(|| err_msg!("No key name provided"))?;

        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(Some(entry)) => {
                    let results = KeyEntryListHandle::create(FfiKeyEntryList::from(entry));
                    cb(cb_id, ErrorCode::Success, results)
                }
                Ok(None) => {
                    cb(cb_id, ErrorCode::Success, KeyEntryListHandle::invalid())
                }
                Err(err) => cb(cb_id, set_last_error(Some(err)), KeyEntryListHandle::invalid()),
            }
        );

        spawn_ok(async move {
            let result = FFI_SESSIONS.cancellable(handle, async {
                let mut session = FFI_SESSIONS.borrow(handle).await?;
                session.fetch_key(
                    name.as_str(),
                    for_update != 0
                ).await
            }).await.and_then(|res| res);
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_fetch_all_keys(
    handle: SessionHandle,
    alg: FfiStr<'_>,
    thumbprint: FfiStr<'_>,
    tag_filter: FfiStr<'_>,
    limit: i64,
    for_update: i8,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, results: KeyEntryListHandle)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Fetch all keys");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let alg = alg.into_opt_string();
        let thumbprint = thumbprint.into_opt_string();
        let tag_filter = tag_filter.as_opt_str().map(TagFilter::from_str).transpose()?;
        let limit = if limit < 0 { None } else {Some(limit)};

        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(entries) => {
                    let results = KeyEntryListHandle::create(FfiKeyEntryList::from(entries));
                    cb(cb_id, ErrorCode::Success, results)
                }
                Err(err) => cb(cb_id, set_last_error(Some(err)), KeyEntryListHandle::invalid()),
            }
        );

        spawn_ok(async move {
            let result = FFI_SESSIONS.cancellable(handle, async {
                let mut session = FFI_SESSIONS.borrow(handle).await?;
                session.fetch_all_keys(
                    alg.as_deref(),
                    thumbprint.as_deref(),
                    tag_filter,
                    limit,
                    for_update != 0
                ).await
            }).await.and_then(|res| res);
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_update_key(
    handle: SessionHandle,
    name: FfiStr<'_>,
    metadata: FfiStr<'_>,
    tags: FfiStr<'_>,
    expiry_ms: i64,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Update key");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let name = name.into_opt_string().ok_or_else(|| err_msg!("No key name provided"))?;
        let metadata = metadata.into_opt_string();
        let tags = if let Some(tags) = tags.as_opt_str() {
            Some(
                serde_json::from_str::<EntryTagSet<'static>>(tags)
                    .map_err(err_map!("Error decoding tags"))?
                    .into_vec(),
            )
        } else {
            None
        };
        let expiry_ms = if expiry_ms < 0 {
            None
        } else {
            Some(expiry_ms)
        };
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(_) => {
                    cb(cb_id, ErrorCode::Success)
                }
                Err(err) => cb(cb_id, set_last_error(Some(err))),
            }
        );

        spawn_ok(async move {
            let result = FFI_SESSIONS.cancellable(handle, async {
                let mut session = FFI_SESSIONS.borrow(handle).await?;
                session.update_key(
                    &name,
                    metadata.as_deref(),
                    tags.as_deref(),
                    expiry_ms,

                ).await
            }).await.and_then(|res| res);
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_remove_key(
    handle: SessionHandle,
    name: FfiStr<'_>,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Remove key");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let name = name.into_opt_string().ok_or_else(|| err_msg!("No key name provided"))?;
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(_) => {
                    cb(cb_id, ErrorCode::Success)
                }
                Err(err) => cb(cb_id, set_last_error(Some(err))),
            }
        );

        spawn_ok(async move {
            let result = FFI_SESSIONS.cancellable(handle, async {
                let mut session = FFI_SESSIONS.borrow(handle).await?;
                session.remove_key(
                    &name,
                ).await
            }).await.and_then(|res| res);
            cb.resolve(result);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_session_close(
    handle: SessionHandle,
    commit: i8,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("Close session");
        let cb = cb.map(|cb| {
            EnsureCallback::new(move |result|
                match result {
                    Ok(_) => cb(cb_id, ErrorCode::Success),
                    Err(err) => {
                        cb(cb_id, set_last_error(Some(err)))
                    }
                }
            )
        });
        spawn_ok(async move {
            let result = async {
                // the Session may have been removed due to the Store being closed
                if let Some(session) = FFI_SESSIONS.remove(handle).await {
                    let (session, interrupted) = session?;
                    if commit == 0 {
                        // not necessary - rollback is automatic for txn,
                        // and for regular session there is no action to perform
                        // > session.rollback().await?;
                    } else if interrupted {
                        // an operation was abandoned part way through, so the
                        // session is discarded (rolling back) instead of committed
                        drop(session);
                        return Err(err_msg!(
                            Custom,
                            "Session closed while an operation was in progress, not committed"
                        ));
                    } else {
                        session.commit().await?;
                    }
                    debug!("Closed session {}", handle);
                } else {
                    debug!("Session not found for closing: {}", handle);
                }
                Ok(())
            }.await;
            if let Some(cb) = cb {
                cb.resolve(result);
            }
            else if let Err(err) = result {
                error!("{}", err);
            }
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_list_sessions(
    handle: StoreHandle,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, results: FfiHandleList)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("List sessions");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(rows) => {
                    let res = FfiHandleList::from(rows);
                    cb(cb_id, ErrorCode::Success, res)
                },
                Err(err) => cb(cb_id, set_last_error(Some(err)), FfiHandleList::invalid()),
            }
        );
        spawn_ok(async move {
            cb.resolve(FFI_SESSIONS.keys(handle).await);
        });
        Ok(ErrorCode::Success)
    }
}

#[no_mangle]
pub extern "C" fn askar_store_list_scans(
    handle: StoreHandle,
    cb: Option<extern "C" fn(cb_id: CallbackId, err: ErrorCode, results: FfiHandleList)>,
    cb_id: CallbackId,
) -> ErrorCode {
    catch_err! {
        trace!("List scans");
        let cb = cb.ok_or_else(|| err_msg!("No callback provided"))?;
        let cb = EnsureCallback::new(move |result|
            match result {
                Ok(rows) => {
                    let res = FfiHandleList::from(rows);
                    cb(cb_id, ErrorCode::Success, res)
                },
                Err(err) => cb(cb_id, set_last_error(Some(err)), FfiHandleList::invalid()),
            }
        );
        spawn_ok(async move {
            cb.resolve(FFI_SCANS.keys(handle).await);
        });
        Ok(ErrorCode::Success)
    }
}

#[cfg(test)]
mod tests {
    use std::{future::pending, sync::mpsc, time::Duration};

    use super::*;
    use crate::future::{block_on, sleep, spawn_ok, timeout};

    #[test]
    fn remove_interrupts_operations_in_progress() {
        block_on(async {
            let map = Arc::new(StoreResourceMap::<SessionHandle, String>::new());
            let handle = map.insert(StoreHandle(1), "value".to_string()).await;
            let (tx, rx) = mpsc::channel();

            // one operation which never completes, like a query on a dead connection,
            // and a second which is queued behind it
            for n in 0..2 {
                let map = map.clone();
                let tx = tx.clone();
                spawn_ok(async move {
                    let res = map
                        .cancellable(handle, async {
                            let _session = map.borrow(handle).await?;
                            pending::<()>().await;
                            Ok::<_, Error>(())
                        })
                        .await
                        .and_then(|res| res);
                    tx.send((n, res.is_err())).unwrap();
                });
            }
            sleep(Duration::from_millis(100)).await;
            assert!(rx.try_recv().is_err(), "operations should be pending");

            let (value, interrupted) = timeout(Duration::from_secs(5), map.remove(handle))
                .await
                .expect("remove blocked on operation in progress")
                .expect("missing resource")
                .unwrap();
            assert_eq!(value, "value");
            assert!(interrupted);

            for _ in 0..2 {
                let (_, failed) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(failed, "operation should have been cancelled");
            }
            assert!(map.borrow(handle).await.is_err());
        });
    }

    #[test]
    fn remove_when_idle_is_not_interrupted() {
        block_on(async {
            let map = StoreResourceMap::<SessionHandle, String>::new();
            let handle = map.insert(StoreHandle(1), "value".to_string()).await;
            let out = map.cancellable(handle, async { 5 }).await.unwrap();
            assert_eq!(out, 5);
            let (value, interrupted) = map.remove(handle).await.unwrap().unwrap();
            assert_eq!(value, "value");
            assert!(!interrupted);
        });
    }
}
