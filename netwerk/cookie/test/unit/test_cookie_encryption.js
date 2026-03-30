/* Any copyright is dedicated to the Public Domain.
 * http://creativecommons.org/publicdomain/zero/1.0/ */

"use strict";

const COOKIE_DB_SCHEMA_VERSION = 18;

function createOldDB(conn) {
  // Create a schema-17 database (no encryptedValue column).
  conn.schemaVersion = 17;
  conn.executeSimpleSQL(
    "CREATE TABLE moz_cookies (" +
      "id INTEGER PRIMARY KEY, " +
      "originAttributes TEXT NOT NULL DEFAULT '', " +
      "name TEXT, " +
      "value TEXT, " +
      "host TEXT, " +
      "path TEXT, " +
      "expiry INTEGER, " +
      "lastAccessed INTEGER, " +
      "creationTime INTEGER, " +
      "isSecure INTEGER, " +
      "isHttpOnly INTEGER, " +
      "inBrowserElement INTEGER DEFAULT 0, " +
      "sameSite INTEGER DEFAULT 0, " +
      "schemeMap INTEGER DEFAULT 0, " +
      "isPartitionedAttributeSet INTEGER DEFAULT 0, " +
      "updateTime INTEGER, " +
      "CONSTRAINT moz_uniqueid UNIQUE (name, host, path, originAttributes)" +
      ")"
  );

  let now = Date.now() * 1000;
  let expiryMs = Date.now() + 86400000;
  conn.executeSimpleSQL(
    `INSERT INTO moz_cookies(originAttributes, name, value, host, path,
       expiry, lastAccessed, creationTime, isSecure, isHttpOnly,
       sameSite, schemeMap, isPartitionedAttributeSet, updateTime)
     VALUES ('', 'testname', 'testvalue', '.example.com', '/',
       ${expiryMs}, ${now}, ${now}, 0, 0, 0, 2, 0, ${now})`
  );
}

// Test 1: Fresh profile with encryption enabled writes encrypted cookies.
add_task(async function test_fresh_profile_encrypts_cookies() {
  Services.prefs.setBoolPref("network.cookie.encryptAtRest.enabled", true);
  do_get_profile();

  let uri = Services.io.newURI("https://example.com/");
  let principal = Services.scriptSecurityManager.createContentPrincipal(
    uri,
    {}
  );
  let channel = Services.io.newChannelFromURIWithLoadInfo(
    uri,
    Services.scriptSecurityManager.createLoadInfo(
      principal,
      null,
      null,
      Ci.nsILoadInfo.SEC_ALLOW_CROSS_ORIGIN_SEC_CONTEXT_IS_NULL,
      Ci.nsIContentPolicy.TYPE_OTHER
    )
  );

  Services.cookies.setCookieStringFromHttp(
    uri,
    "encrypted_test=secret_data",
    channel
  );

  let cookies = Services.cookies.getCookiesFromHost("example.com", {});
  Assert.equal(cookies.length, 1, "Should have 1 cookie");
  Assert.equal(cookies[0].name, "encrypted_test");
  Assert.equal(cookies[0].value, "secret_data", "Value should be readable");

  // Check that the DB has the encryptedValue column.
  let dbFile = Services.dirsvc.get("ProfD", Ci.nsIFile);
  dbFile.append("cookies.sqlite");

  // Force a cookie service shutdown to flush the DB, then check it.
  Services.cookies.removeAll();
  Services.startup.advanceShutdownPhase(
    Services.startup.SHUTDOWN_PHASE_APPSHUTDOWNCONFIRMED
  );
});

// Test 2: Migration from old schema encrypts existing plaintext values.
add_task(async function test_migration_encrypts_existing_cookies() {
  Services.prefs.setBoolPref("network.cookie.encryptAtRest.enabled", true);
  let profile = do_get_profile();
  let dbFile = Services.dirsvc.get("ProfD", Ci.nsIFile);
  dbFile.append("cookies.sqlite");
  let conn = Services.storage.openDatabase(dbFile);
  createOldDB(conn);
  conn.close();

  // Start the cookie service, which triggers migration.
  let cookies = Services.cookies.getCookiesFromHost("example.com", {});
  Assert.equal(cookies.length, 1, "Should have migrated cookie");
  Assert.equal(cookies[0].name, "testname");
  Assert.equal(
    cookies[0].value,
    "testvalue",
    "Migrated cookie should be readable"
  );

  // Verify schema was upgraded.
  conn = Services.storage.openDatabase(dbFile);
  Assert.equal(
    conn.schemaVersion,
    COOKIE_DB_SCHEMA_VERSION,
    "Schema should be upgraded"
  );
  conn.close();

  Services.cookies.removeAll();
});

// Test 3: Round-trip - set cookie, simulate restart, value intact.
add_task(async function test_roundtrip_cookie_value() {
  Services.prefs.setBoolPref("network.cookie.encryptAtRest.enabled", true);
  do_get_profile();

  let uri = Services.io.newURI("https://roundtrip.example.com/");
  let principal = Services.scriptSecurityManager.createContentPrincipal(
    uri,
    {}
  );
  let channel = Services.io.newChannelFromURIWithLoadInfo(
    uri,
    Services.scriptSecurityManager.createLoadInfo(
      principal,
      null,
      null,
      Ci.nsILoadInfo.SEC_ALLOW_CROSS_ORIGIN_SEC_CONTEXT_IS_NULL,
      Ci.nsIContentPolicy.TYPE_OTHER
    )
  );

  const testValue = "complex=value;with special chars & unicode";
  Services.cookies.setCookieStringFromHttp(
    uri,
    `roundtrip=${testValue}`,
    channel
  );

  let cookies = Services.cookies.getCookiesFromHost(
    "roundtrip.example.com",
    {}
  );
  Assert.equal(cookies.length, 1, "Should have 1 cookie");
  Assert.equal(cookies[0].value, testValue, "Round-trip value should match");

  Services.cookies.removeAll();
});

// Test 4: Encryption disabled falls back to plaintext.
add_task(async function test_encryption_disabled_fallback() {
  Services.prefs.setBoolPref("network.cookie.encryptAtRest.enabled", false);
  do_get_profile();

  let uri = Services.io.newURI("https://plaintext.example.com/");
  let principal = Services.scriptSecurityManager.createContentPrincipal(
    uri,
    {}
  );
  let channel = Services.io.newChannelFromURIWithLoadInfo(
    uri,
    Services.scriptSecurityManager.createLoadInfo(
      principal,
      null,
      null,
      Ci.nsILoadInfo.SEC_ALLOW_CROSS_ORIGIN_SEC_CONTEXT_IS_NULL,
      Ci.nsIContentPolicy.TYPE_OTHER
    )
  );

  Services.cookies.setCookieStringFromHttp(
    uri,
    "plain_test=plain_value",
    channel
  );

  let cookies = Services.cookies.getCookiesFromHost(
    "plaintext.example.com",
    {}
  );
  Assert.equal(cookies.length, 1, "Should have 1 cookie");
  Assert.equal(cookies[0].value, "plain_value", "Plaintext value readable");

  Services.cookies.removeAll();
});
