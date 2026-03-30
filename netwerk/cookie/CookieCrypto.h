/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#ifndef mozilla_net_CookieCrypto_h
#define mozilla_net_CookieCrypto_h

#include "mozilla/Mutex.h"
#include "nsString.h"
#include "ScopedNSSTypes.h"

#include <vector>

namespace mozilla {
namespace net {

// Handles AES-256-GCM encryption/decryption of cookie values using a key
// stored in the OS keystore via nsIOSKeyStore.
class CookieCrypto final {
 public:
  // Initialize the encryption subsystem. Retrieves or generates the
  // encryption key from the OS keystore. Must be called from the main thread.
  // Returns false if encryption is unavailable (keystore error, pref
  // disabled, etc.), in which case all Encrypt/Decrypt calls will fail.
  static bool Initialize();

  // Encrypt a cookie value. Returns true on success, with the ciphertext
  // (IV + GCM ciphertext + tag) written to aOut as a Base64-encoded string.
  // Thread-safe after Initialize().
  static bool Encrypt(const nsACString& aPlaintext, nsACString& aOut);

  // Decrypt a previously encrypted cookie value. Returns true on success.
  // aEncrypted is Base64-encoded ciphertext produced by Encrypt().
  // Thread-safe after Initialize().
  static bool Decrypt(const nsACString& aEncrypted, nsACString& aOut);

  // Whether encryption is available (Initialize succeeded and pref enabled).
  static bool IsAvailable();

 private:
  CookieCrypto() = delete;

  static bool sInitialized;
  static bool sAvailable;
  static UniquePK11SymKey sKey;
  static Mutex sMutex MOZ_UNANNOTATED;

  static nsresult DoCipher(const std::vector<uint8_t>& aIn,
                           std::vector<uint8_t>& aOut, bool aEncrypt);
};

}  // namespace net
}  // namespace mozilla

#endif  // mozilla_net_CookieCrypto_h
