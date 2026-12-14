# Installation

<!-- SIDEBAR _Sidebar.md -->
<!-- BREADCRUMB watchOS href=../PowerAuth-SDK-for-watchOS -->

This chapter describes how to get PowerAuth SDK for watchOS up and running in your app. In the current version, the SDK is distributed via Swift Package Manager.

To distinguish between SDKs, the following short terms will be used in this document:

- **iOS SDK**, as short term for *PowerAuth SDK for iOS*
- **Watch SDK** as short term for *PowerAuth SDK for watchOS*

## Swift Package Manager

Add `https://github.com/wultra/powerauth-mobile-watch-sdk` repository as a package in Xcode UI and add the `PowerAuth2ForWatch` library as a dependency.

Alternatively, you can add the dependency manually. For example:

```swift
// swift-tools-version:6.3
import PackageDescription
let package = Package(
    name: "YourLibrary",
    platforms: [
        .watchOS(.v9)
    ],
    products: [
        .library(
            name: "YourLibrary",
            targets: ["YourLibrary"]
        ),
    ],
    dependencies: [
        .package(url: "https://github.com/wultra/powerauth-mobile-watch-sdk", from: "2.1.0")
    ],
    targets: [
        .target(
            name: "YourLibrary",
            dependencies: [
                .product(name: "PowerAuth2ForWatch", package: "powerauth-mobile-watch-sdk")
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
