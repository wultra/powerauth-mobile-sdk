# Changelog

<!--------------------------------------------------->
## 2.1.1 (TBA)

### Both platforms

- Allow empty `identityAttributes` in custom activation for protocol V4 ([976](https://github.com/wultra/powerauth-mobile-sdk/issues/976)).

### Apple

- Fixed `PowerAuthClientConfiguration.sslValidationStrategy` not being applied to HTTP requests ([965](https://github.com/wultra/powerauth-mobile-sdk/issues/965)).
- Removed CocoaPods integration. Use Swift Package Manager to integrate the SDK ([971](https://github.com/wultra/powerauth-mobile-sdk/issues/971)).

<!--------------------------------------------------->
## 2.1.0 (November 2026)

### Both platforms

- Added authenticated activation rename API for Apple and Android SDKs ([748](https://github.com/wultra/powerauth-mobile-sdk/issues/748))
- Activation status now includes the optional expiration time of a temporary activation block ([900](https://github.com/wultra/powerauth-mobile-sdk/issues/900))

### Apple

- Minimum deployment targets raised to iOS 15.0, tvOS 15.0 and watchOS 9.0 to support Xcode 27 ([947](https://github.com/wultra/powerauth-mobile-sdk/issues/947)).

<!--------------------------------------------------->
## 2.0.1 (September 2026)

### Both platforms

- End-to-end request encryption no longer fails immediately when local time is not synchronized. The SDK now logs a warning and continues with request encryption ([936](https://github.com/wultra/powerauth-mobile-sdk/issues/936)).
- Restored activation state enum ordinal values for compatibility with PowerAuth SDK 1.9.x ([941](https://github.com/wultra/powerauth-mobile-sdk/issues/941)).

### Apple

- Device specific data is now stored in the keychain, to avoid changes of the possession factor key when TestFlight distribution is used. Possession factor key cached by SDK 1.9.x is now reused ([944](https://github.com/wultra/powerauth-mobile-sdk/issues/944)).

<!--------------------------------------------------->
## 2.0.0 (August 2026)

### Important notice

- If you already using older versions of SDK, then please read our [Migration guide from 1.9.x to 2.0.x version](Migration-from-1.9-to-2.0.md)
- This version of SDK requires PowerAuth Server version `1.9.0+` or `2.0.0+`, depending on PowerAuth Mobile SDK configuration. Check [Support and Compatibility](Readme.md#support-and-compatibility) for more details.

### Both platforms

- OpenSSL upgraded to version `3.5.6`
- PowerAuth protocol version 4.0 introduces major cryptographic upgrades to strengthen long-term security and add post-quantum protection. Signature and key agreement mechanisms now use larger elliptic curves (P-384) and optionally operate in hybrid mode with quantum-resistant ML-DSA and ML-KEM algorithms. The end-to-end encryption scheme transitions from ECIES with AES-128/CBC and HMAC-SHA-256 to an AEAD design using AES-256/CTR with KMAC-256, providing stronger integrity and confidentiality guarantees. Overall, version 4.0 modernizes the protocol to align with emerging cryptographic standards and resist future quantum attacks.
- Existing activations can be upgraded to the new PowerAuth protocol version 4.0 using the authenticated protocol upgrade procedure.
- You can select a level of security that suits your business needs. See the `PowerAuthConfiguration` documentation for more details.
- PowerAuth Mobile SDK can optionally operate in a mode fully compatible with legacy PowerAuth protocol version 3.3.
- A new `PowerAuthBiometricConfiguration` class simplifies biometric configuration of the `PowerAuthSDK` class.
- A new `PowerAuthBiometricStatus` class simplifies getting overall state of biometry in the system and `PowerAuthSDK` instance.
- A new `PowerAuthSecureVaultKey` class provides better flexibility for Secure Vault operations.
- PowerAuth Mobile SDK now ensures sensitive keys are not retained in memory.
- Activation using a recovery code is no longer supported.
- External encryption key feature is discontinued and will be removed in the next SDK release.
- Custom possession factor key provided in `PowerAuthAuthentication` is no longer supported.

### Android

- NPE in BiometricAuthentication when keys invalidated by biometric enrollment ([795](https://github.com/wultra/powerauth-mobile-sdk/issues/795))
- Biometric authentication offloaded to the background thread ([677](https://github.com/wultra/powerauth-mobile-sdk/issues/677))
- Change biometric key protection to HMAC-KDF ([888](https://github.com/wultra/powerauth-mobile-sdk/issues/888))
- Transitive dependency breaks biometry support ([886](https://github.com/wultra/powerauth-mobile-sdk/issues/886))

### Apple

- Hide symbols from transient dependencies ([688](https://github.com/wultra/powerauth-mobile-sdk/issues/688))
- Synchronize time with PowerAuth Mobile SDK for watchOS ([551](https://github.com/wultra/powerauth-mobile-sdk/issues/551))
- Missing nullable annotation in `PowerAuthRestApiErrorResponse` ([696](https://github.com/wultra/powerauth-mobile-sdk/issues/696))
- Direct support for Swift Package Manager ([310](https://github.com/wultra/powerauth-mobile-sdk/issues/310))
 

<!--------------------------------------------------->
## 1.9.6 (October 2025)

### Both platforms

- Added support for creating CRS signed with device private key ([707](https://github.com/wultra/powerauth-mobile-sdk/issues/707))

<!--------------------------------------------------->
## 1.9.5 (July 2025)

### Android

- Biometric authentication offloaded to the background thread ([677](https://github.com/wultra/powerauth-mobile-sdk/issues/677))
- ⚠️ **Important notice**
  Disable all interactive UI elements while biometric authentication is in progress. After you call `authenticateUsingBiometrics()`, display a non-interactive “Verifying…” (or similar) progress state and do not accept user input until the SDK callback fires.

  Why: Once the system biometric prompt is dismissed, your app regains focus before the PowerAuth SDK finishes its post-authentication cryptographic work on a background thread. During this brief window, your UI is visible but the authentication result is not ready. If you re-enable buttons or accept gestures too early, the user could trigger actions that assume authentication succeeded (or failed) prematurely. Wait for the callback, then update the UI based on the actual result. 


<!--------------------------------------------------->
## 1.9.4 (April 2025)

### Both platforms

- OpenSSL upgraded to version `3.4.1`

### Apple

- Fixed build problems on Xcode 16.3 ([689](https://github.com/wultra/powerauth-mobile-sdk/issues/689))
- Improved logging - check [documentation for details](ios/Common-SDK-Tasks.md#logs) (PR [685](https://github.com/wultra/powerauth-mobile-sdk/pull/685))

<!--------------------------------------------------->
## 1.9.3 (February 2025)

### Both platforms
 
- OpenSSL upgraded to version `3.4.0`

### Apple

- Added debug symbols to CocoaPods build ([667](https://github.com/wultra/powerauth-mobile-sdk/issues/667))

<!--------------------------------------------------->
## 1.9.2 (October 2024)

### Android

- Fixed temporary key expiration ([635](https://github.com/wultra/powerauth-mobile-sdk/issues/6635))

<!--------------------------------------------------->
## 1.9.1 (October 2024)

### Apple

- Fixed broken fetch for ECIES encryptor ([633](https://github.com/wultra/powerauth-mobile-sdk/issues/633))

<!--------------------------------------------------->
## 1.9.0 (October 2024)

- If you already using older versions of SDK, then please read our [Migration guide from 1.8.x to 1.9.x version](Migration-from-1.8-to-1.9.md)
- This version of SDK requires PowerAuth Server version `1.9.0` and newer. Check [Support and Compatibility](Readme.md#support-and-compatibility) for more details.

### Both platforms

- OpenSSL upgraded to version `1.1.1w`
- Support for PowerAuth protocol version 3.3 ([604](https://github.com/wultra/powerauth-mobile-sdk/issues/604))
- Support for new OIDC activation type ([619](https://github.com/wultra/powerauth-mobile-sdk/issues/619))

### Android

- Added support for devices with 16kB page size ([616](https://github.com/wultra/powerauth-mobile-sdk/issues/616))
- Biometric signatures no longer use the shared key ([620](https://github.com/wultra/powerauth-mobile-sdk/issues/620))
- Fixed JWT signature calculation ([614](https://github.com/wultra/powerauth-mobile-sdk/issues/614))

### Apple

- Fixed JWT signature calculation ([614](https://github.com/wultra/powerauth-mobile-sdk/issues/614))
