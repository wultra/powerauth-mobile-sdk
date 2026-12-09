# SDK Installation

<!-- SIDEBAR _Sidebar.md -->
<!-- BREADCRUMB iOS href=../PowerAuth-SDK-for-iOS -->

This chapter describes how to get PowerAuth SDK for iOS and tvOS up and running in your app. In the current version, the SDK is distributed via Swift Package Manager.

## Supported Platforms

The library is available for the following Apple platforms:

- **iOS** 15.0+
- **mac Catalyst** 15.0+
- **tvOS** 15.0+

To simplify the documentation, we'll use **iOS** for the rest of the documentation and highlight the exceptions only. For example, **tvOS** doesn't support biometry and watch connectivity.

## Swift Package Manager

Add `https://github.com/wultra/powerauth-mobile-sdk` repository as a package in Xcode UI and add the `PowerAuth2` library as a dependency.

Alternatively, you can add the dependency manually. For example:

```swift
// swift-tools-version:6.3
import PackageDescription
let package = Package(
    name: "YourLibrary",
    platforms: [
        .iOS(.v15)
    ],
    products: [
        .library(
            name: "YourLibrary",
            targets: ["YourLibrary"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/wultra/powerauth-mobile-sdk", from: "2.1.0")
    ],
    targets: [
        .target(
            name: "YourLibrary",
            dependencies: [
                .product(name: "PowerAuth2", package: "powerauth-mobile-sdk")
            ]
        )
    ]
)
```

## CocoaPods

<!-- begin box warning -->
CocoaPods integration is no longer available due to the fact that the project is in maintenance mode. Please migrate to Swift Package Manager.
<!-- end -->

## Read Next

- [SDK Configuration](Configuration.md)
