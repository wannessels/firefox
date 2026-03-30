/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

#include "CookieCrypto.h"
#include "CookieLogging.h"

#include "mozilla/Base64.h"
#include "mozilla/Casting.h"
#include "mozilla/StaticPrefs_network.h"
#include "OSKeyStore.h"
#include "pk11pub.h"

namespace mozilla::net {

static const char kKeyLabel[] = "Firefox Cookie Encryption";
static constexpr size_t kIVLength = 12;
static constexpr size_t kKeyLength = 16;  // 128-bit AES (matches OSKeyStore)

bool CookieCrypto::sInitialized = false;
bool CookieCrypto::sAvailable = false;
UniquePK11SymKey CookieCrypto::sKey;
Mutex CookieCrypto::sMutex("CookieCrypto");

// static
bool CookieCrypto::IsAvailable() { return sAvailable; }

// static
bool CookieCrypto::Initialize() {
  MutexAutoLock lock(sMutex);
  if (sInitialized) {
    return sAvailable;
  }
  sInitialized = true;

  if (!StaticPrefs::network_cookie_encryptAtRest_enabled()) {
    COOKIE_LOGSTRING(
        LogLevel::Info,
        ("CookieCrypto::Initialize(): encryption disabled by pref"));
    return false;
  }

  RefPtr<OSKeyStore> keyStore = new OSKeyStore();
  if (!keyStore) {
    COOKIE_LOGSTRING(
        LogLevel::Warning,
        ("CookieCrypto::Initialize(): OS keystore unavailable"));
    return false;
  }

  // Check if our key already exists, generate if not.
  nsAutoCString label(kKeyLabel);
  bool available = false;
  nsresult rv = keyStore->SecretAvailable(label, &available);
  if (NS_FAILED(rv)) {
    COOKIE_LOGSTRING(
        LogLevel::Warning,
        ("CookieCrypto::Initialize(): failed to check key availability"));
    return false;
  }

  if (!available) {
    nsAutoCString recoveryPhrase;
    rv = keyStore->GenerateSecret(label, recoveryPhrase);
    if (NS_FAILED(rv)) {
      COOKIE_LOGSTRING(
          LogLevel::Warning,
          ("CookieCrypto::Initialize(): failed to generate key"));
      return false;
    }
  }

  // Retrieve the raw key bytes via the recovery phrase (Base64-encoded key).
  nsAutoCString recoveryPhrase;
  rv = keyStore->RetrieveRecoveryPhrase(label, recoveryPhrase);
  if (NS_FAILED(rv) || recoveryPhrase.IsEmpty()) {
    COOKIE_LOGSTRING(
        LogLevel::Warning,
        ("CookieCrypto::Initialize(): failed to retrieve key"));
    return false;
  }

  nsAutoCString rawKey;
  rv = Base64Decode(recoveryPhrase, rawKey);
  if (NS_FAILED(rv) || rawKey.Length() != kKeyLength) {
    COOKIE_LOGSTRING(LogLevel::Warning,
                     ("CookieCrypto::Initialize(): invalid key length"));
    return false;
  }

  // Import as a PK11 symmetric key for AES-GCM.
  UniquePK11SlotInfo slot(PK11_GetInternalSlot());
  if (!slot) {
    return false;
  }

  SECItem keyItem;
  keyItem.data =
      BitwiseCast<unsigned char*, const char*>(rawKey.BeginReading());
  keyItem.len = rawKey.Length();
  keyItem.type = siBuffer;

  sKey = UniquePK11SymKey(PK11_ImportSymKey(
      slot.get(), CKM_AES_GCM, PK11_OriginUnwrap, CKA_ENCRYPT | CKA_DECRYPT,
      &keyItem, nullptr));
  if (!sKey) {
    COOKIE_LOGSTRING(
        LogLevel::Warning,
        ("CookieCrypto::Initialize(): failed to import symmetric key"));
    return false;
  }

  sAvailable = true;
  COOKIE_LOGSTRING(LogLevel::Info,
                   ("CookieCrypto::Initialize(): encryption ready"));
  return true;
}

// static
nsresult CookieCrypto::DoCipher(const std::vector<uint8_t>& aIn,
                                std::vector<uint8_t>& aOut, bool aEncrypt) {
  uint8_t ivBuf[kIVLength];
  const uint8_t* dataIn = aIn.data();
  size_t dataInLen = aIn.size();

  if (aEncrypt) {
    UniquePK11SlotInfo slot(PK11_GetInternalSlot());
    if (!slot) {
      return NS_ERROR_FAILURE;
    }
    SECStatus srv = PK11_GenerateRandomOnSlot(slot.get(), ivBuf, kIVLength);
    if (srv != SECSuccess) {
      return NS_ERROR_FAILURE;
    }
  } else {
    if (aIn.size() < kIVLength) {
      return NS_ERROR_FAILURE;
    }
    memcpy(ivBuf, aIn.data(), kIVLength);
    dataIn += kIVLength;
    dataInLen -= kIVLength;
  }

  CK_GCM_PARAMS gcmParams;
  gcmParams.pIv = ivBuf;
  gcmParams.ulIvLen = kIVLength;
  gcmParams.ulIvBits = kIVLength * 8;
  gcmParams.pAAD = nullptr;
  gcmParams.ulAADLen = 0;
  gcmParams.ulTagBits = 128;

  SECItem param;
  param.type = siBuffer;
  param.data = reinterpret_cast<unsigned char*>(&gcmParams);
  param.len = sizeof(gcmParams);

  unsigned int outLen = 0;
  size_t maxOut = dataInLen + 16;
  aOut.resize(maxOut);

  SECStatus srv;
  if (aEncrypt) {
    srv = PK11_Encrypt(sKey.get(), CKM_AES_GCM, &param, aOut.data(), &outLen,
                       maxOut, dataIn, dataInLen);
  } else {
    srv = PK11_Decrypt(sKey.get(), CKM_AES_GCM, &param, aOut.data(), &outLen,
                       maxOut, dataIn, dataInLen);
  }

  if (srv != SECSuccess) {
    aOut.clear();
    return NS_ERROR_FAILURE;
  }

  aOut.resize(outLen);

  if (aEncrypt) {
    std::vector<uint8_t> result;
    result.reserve(kIVLength + outLen);
    result.insert(result.end(), ivBuf, ivBuf + kIVLength);
    result.insert(result.end(), aOut.begin(), aOut.end());
    aOut = std::move(result);
  }

  return NS_OK;
}

// static
bool CookieCrypto::Encrypt(const nsACString& aPlaintext, nsACString& aOut) {
  aOut.Truncate();
  if (!sAvailable) {
    return false;
  }

  const uint8_t* data =
      BitwiseCast<const uint8_t*, const char*>(aPlaintext.BeginReading());
  std::vector<uint8_t> inBytes(data, data + aPlaintext.Length());
  std::vector<uint8_t> outBytes;

  nsresult rv = DoCipher(inBytes, outBytes, true);
  if (NS_FAILED(rv)) {
    return false;
  }

  nsAutoCString raw;
  raw.Assign(BitwiseCast<const char*, const uint8_t*>(outBytes.data()),
             outBytes.size());

  nsAutoCString base64;
  rv = Base64Encode(raw, base64);
  if (NS_FAILED(rv)) {
    return false;
  }

  aOut = std::move(base64);
  return true;
}

// static
bool CookieCrypto::Decrypt(const nsACString& aEncrypted, nsACString& aOut) {
  aOut.Truncate();
  if (!sAvailable) {
    return false;
  }

  nsAutoCString raw;
  nsresult rv = Base64Decode(aEncrypted, raw);
  if (NS_FAILED(rv)) {
    return false;
  }

  const uint8_t* data =
      BitwiseCast<const uint8_t*, const char*>(raw.BeginReading());
  std::vector<uint8_t> inBytes(data, data + raw.Length());
  std::vector<uint8_t> outBytes;

  rv = DoCipher(inBytes, outBytes, false);
  if (NS_FAILED(rv)) {
    return false;
  }

  aOut.Assign(BitwiseCast<const char*, const uint8_t*>(outBytes.data()),
              outBytes.size());
  return true;
}

}  // namespace mozilla::net
