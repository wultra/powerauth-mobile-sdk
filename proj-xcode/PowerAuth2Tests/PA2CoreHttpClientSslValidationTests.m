/*
 * Copyright 2026 Wultra s.r.o.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#import <XCTest/XCTest.h>
#import <PowerAuth2/PowerAuth2.h>
#import "PA2CoreHttpClient.h"

#pragma mark - Test Helpers

@interface PA2MockProtectionSpace : NSURLProtectionSpace
@property (nonatomic, assign) SecTrustRef mockServerTrust;
@end

@implementation PA2MockProtectionSpace

- (SecTrustRef) serverTrust
{
    return _mockServerTrust;
}

@end

@interface PA2DummyChallengeSender : NSObject <NSURLAuthenticationChallengeSender>
@end

@implementation PA2DummyChallengeSender
- (void) useCredential:(NSURLCredential *)credential forAuthenticationChallenge:(NSURLAuthenticationChallenge *)challenge {}
- (void) continueWithoutCredentialForAuthenticationChallenge:(NSURLAuthenticationChallenge *)challenge {}
- (void) cancelAuthenticationChallenge:(NSURLAuthenticationChallenge *)challenge {}
@end

@interface PA2RecordingSslValidationStrategy : NSObject <PowerAuthClientSslValidationStrategy>
@property (nonatomic, assign) NSUInteger callCount;
@property (nonatomic, weak) NSURLSession * lastSession;
@property (nonatomic, strong) NSURLAuthenticationChallenge * lastChallenge;
@property (nonatomic, assign) NSURLSessionAuthChallengeDisposition responseDisposition;
@property (nonatomic, strong, nullable) NSURLCredential * responseCredential;
@end

@implementation PA2RecordingSslValidationStrategy

- (void) validateSslForSession:(nonnull NSURLSession *)session
                     challenge:(nonnull NSURLAuthenticationChallenge *)challenge
             completionHandler:(void (^ _Nonnull)(NSURLSessionAuthChallengeDisposition, NSURLCredential * _Nullable))completionHandler
{
    _callCount += 1;
    _lastSession = session;
    _lastChallenge = challenge;
    completionHandler(_responseDisposition, _responseCredential);
}

@end

#pragma mark - Tests

@interface PA2CoreHttpClientSslValidationTests : XCTestCase
@end

@implementation PA2CoreHttpClientSslValidationTests

- (PA2CoreHttpClient *) createClientWithStrategy:(nullable id<PowerAuthClientSslValidationStrategy>)strategy
{
    PowerAuthClientConfiguration * config = [[PowerAuthClientConfiguration alloc] init];
    config.sslValidationStrategy = strategy;
    id<PA2SessionInterface> dummySessionInterface = (id<PA2SessionInterface>)[[NSObject alloc] init];
    return [[PA2CoreHttpClient alloc] initWithConfiguration:config
                                           sessionInterface:dummySessionInterface
                                            completionQueue:dispatch_get_main_queue()
                                                    baseUrl:@"https://example.com"];
}

- (NSURLAuthenticationChallenge *) createChallengeWithAuthMethod:(NSString *)authMethod
{
    PA2MockProtectionSpace * space = [[PA2MockProtectionSpace alloc] initWithHost:@"example.com"
                                                                             port:443
                                                                         protocol:NSURLProtectionSpaceHTTPS
                                                                            realm:nil
                                                             authenticationMethod:authMethod];
    space.mockServerTrust = NULL;
    PA2DummyChallengeSender * sender = [[PA2DummyChallengeSender alloc] init];
    NSURLAuthenticationChallenge * challenge = [[NSURLAuthenticationChallenge alloc] initWithProtectionSpace:space
                                                                                          proposedCredential:nil
                                                                                        previousFailureCount:0
                                                                                             failureResponse:nil
                                                                                                       error:nil
                                                                                                      sender:sender];
    XCTAssertNotNil(challenge);
    return challenge;
}

- (void) testSslValidationStrategyInvokedForServerTrustChallenge
{
    PA2RecordingSslValidationStrategy * strategy = [[PA2RecordingSslValidationStrategy alloc] init];
    strategy.responseDisposition = NSURLSessionAuthChallengeCancelAuthenticationChallenge;
    strategy.responseCredential = nil;

    PA2CoreHttpClient * client = [self createClientWithStrategy:strategy];
    id<NSURLSessionDelegate> delegate = client.urlSession.delegate;
    XCTAssertNotNil(delegate);
    XCTAssertTrue([delegate respondsToSelector:@selector(URLSession:didReceiveChallenge:completionHandler:)]);

    NSURLAuthenticationChallenge * challenge = [self createChallengeWithAuthMethod:NSURLAuthenticationMethodServerTrust];

    __block BOOL completionCalled = NO;
    __block NSURLSessionAuthChallengeDisposition receivedDisposition = NSURLSessionAuthChallengePerformDefaultHandling;
    __block NSURLCredential * receivedCredential = nil;

    [delegate URLSession:client.urlSession
     didReceiveChallenge:challenge
       completionHandler:^(NSURLSessionAuthChallengeDisposition disposition, NSURLCredential * _Nullable credential) {
        completionCalled = YES;
        receivedDisposition = disposition;
        receivedCredential = credential;
    }];

    XCTAssertTrue(completionCalled);
    XCTAssertEqual(strategy.callCount, 1U);
    XCTAssertEqual(strategy.lastSession, client.urlSession);
    XCTAssertEqual(strategy.lastChallenge, challenge);
    XCTAssertEqual(receivedDisposition, NSURLSessionAuthChallengeCancelAuthenticationChallenge);
    XCTAssertNil(receivedCredential);
}

- (void) testSslValidationStrategyNotInvokedForNonServerTrustChallenge
{
    PA2RecordingSslValidationStrategy * strategy = [[PA2RecordingSslValidationStrategy alloc] init];
    strategy.responseDisposition = NSURLSessionAuthChallengeCancelAuthenticationChallenge;

    PA2CoreHttpClient * client = [self createClientWithStrategy:strategy];
    id<NSURLSessionDelegate> delegate = client.urlSession.delegate;
    XCTAssertNotNil(delegate);

    NSArray<NSString *> * nonServerTrustMethods = @[
        NSURLAuthenticationMethodClientCertificate,
        NSURLAuthenticationMethodHTTPBasic,
        NSURLAuthenticationMethodNTLM
    ];

    for (NSString * method in nonServerTrustMethods) {
        NSURLAuthenticationChallenge * challenge = [self createChallengeWithAuthMethod:method];
        __block BOOL completionCalled = NO;
        __block NSURLSessionAuthChallengeDisposition receivedDisposition = NSURLSessionAuthChallengeCancelAuthenticationChallenge;
        __block NSURLCredential * receivedCredential = nil;

        [delegate URLSession:client.urlSession
         didReceiveChallenge:challenge
           completionHandler:^(NSURLSessionAuthChallengeDisposition disposition, NSURLCredential * _Nullable credential) {
            completionCalled = YES;
            receivedDisposition = disposition;
            receivedCredential = credential;
        }];

        XCTAssertTrue(completionCalled);
        XCTAssertEqual(strategy.callCount, 0U);
        XCTAssertEqual(receivedDisposition, NSURLSessionAuthChallengePerformDefaultHandling);
        XCTAssertNil(receivedCredential);
    }
}

- (void) testDefaultNilSslValidationStrategyUsesNoDelegate
{
    PA2CoreHttpClient * client = [self createClientWithStrategy:nil];
    XCTAssertNil(client.urlSession.delegate);
}

- (void) testNoValidationStrategyWithNullServerTrustCancelsChallenge
{
    PowerAuthClientSslNoValidationStrategy * strategy = [[PowerAuthClientSslNoValidationStrategy alloc] init];
    PA2CoreHttpClient * client = [self createClientWithStrategy:strategy];
    id<NSURLSessionDelegate> delegate = client.urlSession.delegate;
    XCTAssertNotNil(delegate);

    NSURLAuthenticationChallenge * challenge = [self createChallengeWithAuthMethod:NSURLAuthenticationMethodServerTrust];
    __block BOOL completionCalled = NO;
    __block NSURLSessionAuthChallengeDisposition receivedDisposition = NSURLSessionAuthChallengePerformDefaultHandling;
    __block NSURLCredential * receivedCredential = nil;

    [delegate URLSession:client.urlSession
     didReceiveChallenge:challenge
       completionHandler:^(NSURLSessionAuthChallengeDisposition disposition, NSURLCredential * _Nullable credential) {
        completionCalled = YES;
        receivedDisposition = disposition;
        receivedCredential = credential;
    }];

    XCTAssertTrue(completionCalled);
    XCTAssertEqual(receivedDisposition, NSURLSessionAuthChallengeCancelAuthenticationChallenge);
    XCTAssertNil(receivedCredential);
}

- (void) testHttpClientDeallocatesWithoutRetainCycle
{
    __weak PA2CoreHttpClient * weakClientWithStrategy = nil;
    @autoreleasepool {
        PA2RecordingSslValidationStrategy * strategy = [[PA2RecordingSslValidationStrategy alloc] init];
        PA2CoreHttpClient * client = [self createClientWithStrategy:strategy];
        weakClientWithStrategy = client;
        XCTAssertNotNil(weakClientWithStrategy);
        XCTAssertNotNil(client.urlSession.delegate);
    }
    XCTAssertNil(weakClientWithStrategy);

    __weak PA2CoreHttpClient * weakClientDefault = nil;
    @autoreleasepool {
        PA2CoreHttpClient * client = [self createClientWithStrategy:nil];
        weakClientDefault = client;
        XCTAssertNotNil(weakClientDefault);
        XCTAssertNil(client.urlSession.delegate);
    }
    XCTAssertNil(weakClientDefault);
}

@end
