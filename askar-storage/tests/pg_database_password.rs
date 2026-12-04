//! Check that a new database password is used for new connections only.

#![cfg(feature = "pg_test")]

use askar_storage::{
    future::block_on, generate_raw_store_key, Backend, BackendSession, ManageBackend,
    StoreKeyMethod,
};

#[test]
fn set_database_password() {
    block_on(async move {
        let pg_url = std::env::var("POSTGRES_URL").expect("'POSTGRES_URL' must be defined");
        let mut url = url::Url::parse(&pg_url).unwrap();
        let password = url.password().unwrap_or("").to_owned();
        url.set_path("/test-db-password");
        // the schema checks that the other connect options are kept
        url.set_query(Some("max_connections=2&schema=test_db_password"));
        let key = generate_raw_store_key(None).unwrap();
        let db = url
            .as_str()
            .provision_backend(StoreKeyMethod::RawKey, key.as_ref(), None, true)
            .await
            .expect("Error provisioning store");

        // holds a connection, so the next session has to open a new one
        let mut held = db.session(None, false).unwrap();
        held.ping().await.expect("Error starting session");

        db.set_database_password("wrong-password").unwrap();
        let mut sess = db.session(None, false).unwrap();
        sess.ping()
            .await
            .expect_err("expected the wrong password to be rejected");
        held.ping()
            .await
            .expect("open connection must keep working");

        db.set_database_password(&password).unwrap();
        let mut sess = db.session(None, false).unwrap();
        sess.ping()
            .await
            .expect("Error connecting with new password");
        sess.close(false).await.unwrap();
        held.close(false).await.unwrap();
        db.close().await.unwrap();
    });
}
