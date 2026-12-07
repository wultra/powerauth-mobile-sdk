/*
 * Copyright 2021 Wultra s.r.o.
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

/**
The `PowerAuthActivationTests` test class validates `PowerAuthActivation` object logic.
*/
@interface PowerAuthActivationTests : XCTestCase
@end

@implementation PowerAuthActivationTests

#pragma mark - Activation status

- (void) testActivationStateInternalValues
{
    // These ordinals should remain compatible with PowerAuth SDK 1.9.x.
    XCTAssertEqual(PowerAuthActivationState_PendingCommit, 2);
    XCTAssertEqual(PowerAuthActivationState_Active, 3);
    XCTAssertEqual(PowerAuthActivationState_Blocked, 4);
    XCTAssertEqual(PowerAuthActivationState_Removed, 5);
    XCTAssertEqual(PowerAuthActivationState_Deadlock, 128);
}

#pragma mark - Code

- (void) testRegularActivation
{
    NSError * error = nil;
    PowerAuthActivation * act1 = [PowerAuthActivation activationWithActivationCode:@"VVVVV-VVVVV-VVVVV-VTFVA" name:nil error:&error];
    XCTAssertNotNil(act1);
    XCTAssertNil(error);
    XCTAssertEqualObjects(@"CODE", act1.activationType);
    XCTAssertEqualObjects(@{@"code":@"VVVVV-VVVVV-VVVVV-VTFVA"}, act1.identityAttributes);
    XCTAssertEqualObjects(@"VVVVV-VVVVV-VVVVV-VTFVA", act1.activationCode.activationCode);
    XCTAssertNil(act1.name);
    XCTAssertNil(act1.extras);
    XCTAssertNil(act1.customAttributes);
    XCTAssertTrue([act1 validate:nil]);
    
    PowerAuthActivation * act2 = [PowerAuthActivation activationWithActivationCode:@"3PZ2Z-DOXSL-PSSQI-I5VBA#MEQCIHP3LQ7WLDEPe8WCgdQ8CSwyxbErroYlGO+K6pIX1JyhAiAn6wEnaNp1mDdKlWb16Ma8eTKycRcZ+75TYV/zn0yvFw=="
                                                                              name:@"Troyplatnitchka"
                                                                             error:&error];
    XCTAssertNotNil(act2);
    XCTAssertNil(error);
    XCTAssertEqualObjects(@"CODE", act2.activationType);
    XCTAssertEqualObjects(@{@"code":@"3PZ2Z-DOXSL-PSSQI-I5VBA"}, act2.identityAttributes);
    XCTAssertEqualObjects(@"3PZ2Z-DOXSL-PSSQI-I5VBA", act2.activationCode.activationCode);
    XCTAssertEqualObjects(@"MEQCIHP3LQ7WLDEPe8WCgdQ8CSwyxbErroYlGO+K6pIX1JyhAiAn6wEnaNp1mDdKlWb16Ma8eTKycRcZ+75TYV/zn0yvFw==", act2.activationCode.activationSignature);
    XCTAssertEqualObjects(@"Troyplatnitchka", act2.name);
    XCTAssertTrue([act2 validate:nil]);
    
    PowerAuthActivation * act3 = [[PowerAuthActivation activationWithActivationCode:@"55555-55555-55555-55YMA"
                                                                               name:@"Troyplatnitchka"
                                                                              error:&error] withAdditionalActivationOtp:@"1234"];
    XCTAssertNotNil(act3);
    XCTAssertNil(error);
    XCTAssertEqualObjects(@"CODE", act3.activationType);
    XCTAssertEqualObjects(@{@"code":@"55555-55555-55555-55YMA"}, act3.identityAttributes);
    XCTAssertEqualObjects(@"55555-55555-55555-55YMA", act3.activationCode.activationCode);
    XCTAssertEqualObjects(@"Troyplatnitchka", act3.name);
    XCTAssertEqualObjects(@"1234", act3.additionalActivationOtp);
    XCTAssertTrue([act3 validate:nil]);
}

- (void) testRegularActivationInvalid
{
    NSError * error = nil;
    PowerAuthActivation * act1 = [PowerAuthActivation activationWithActivationCode:@"1234" name:nil error:&error];
    XCTAssertNil(act1);
    XCTAssertTrue([PowerAuthErrorDomain isEqualToString:error.domain]);
    XCTAssertEqual(PowerAuthErrorCode_InvalidActivationCode, error.code);
}

#pragma mark - OIDC

- (void) testOidcActivation
{
    NSString * providerId = @"abc123";
    NSString * code = @"ABCDEFGH";
    NSString * nonce = @"K1mP3rT9bQ8lV6zN7sW2xY4dJ5oU0fA1gH29o";
    NSString * codeVerifier = @"G3hsI1KZX1o~K0p-5lT3F7yZ4bC8dE2jX9aQ6nO2rP3uS7wT5mV8jW1oY6xB3sD09tR4vU3qM1nG7kL6hV5wY2pJ0aF3eK9dQ8xN4mS2zB7oU5tL1cJ3vX6yP8rE2wO9n";
    id act1Identity = @{ @"method": @"oidc", @"providerId": providerId, @"code": code, @"nonce": nonce };
    id act2Identity = @{ @"method": @"oidc", @"providerId": providerId, @"code": code, @"nonce": nonce, @"codeVerifier": codeVerifier };
    NSError * error = nil;
    PowerAuthActivation * act1 = [PowerAuthActivation activationWithOidcProviderId:providerId code:code nonce:nonce codeVerifier:nil error:&error];
    XCTAssertNotNil(act1);
    XCTAssertNil(error);
    XCTAssertEqualObjects(@"DIRECT", act1.activationType);
    XCTAssertEqualObjects(act1Identity, act1.identityAttributes);
    XCTAssertNil(act1.activationCode);
    XCTAssertNil(act1.name);
    XCTAssertNil(act1.extras);
    XCTAssertNil(act1.customAttributes);
    XCTAssertTrue([act1 validate:nil]);

    PowerAuthActivation * act2 = [PowerAuthActivation activationWithOidcProviderId:providerId code:code nonce:nonce codeVerifier:codeVerifier error:&error];
    XCTAssertNotNil(act2);
    XCTAssertNil(error);
    XCTAssertEqualObjects(@"DIRECT", act2.activationType);
    XCTAssertEqualObjects(act2Identity, act2.identityAttributes);
    XCTAssertNil(act2.activationCode);
    XCTAssertNil(act2.name);
    XCTAssertNil(act2.extras);
    XCTAssertNil(act2.customAttributes);
    XCTAssertTrue([act2 validate:nil]);
}

#pragma mark - Custom

- (void) testCustomActivation
{
    id act1Identity = @{ @"login" : @"johntramonta", @"pass" : @"nbusr123" };
    id act1IdentityExp = @{ @"login" : @"johntramonta", @"pass" : @"nbusr123" };
    
    NSError * error = nil;
    PowerAuthActivation * act1 = [PowerAuthActivation activationWithIdentityAttributes:act1Identity name:nil error:&error];
    XCTAssertNotNil(act1);
    XCTAssertNil(error);
    XCTAssertEqualObjects(@"CUSTOM", act1.activationType);
    XCTAssertEqualObjects(act1IdentityExp, act1.identityAttributes);
    XCTAssertNil(act1.activationCode);
    XCTAssertNil(act1.name);
    XCTAssertNil(act1.extras);
    XCTAssertNil(act1.customAttributes);
    XCTAssertTrue([act1 validate:nil]);
    
    id act2Identity = @{ @"username" : @"elvis", @"password" : @"lives" };
    id act2IdentityExp = @{ @"username" : @"elvis", @"password" : @"lives" };
    
    PowerAuthActivation * act2 = [PowerAuthActivation activationWithIdentityAttributes:act2Identity name:@"Elvis" error:&error];
    XCTAssertNotNil(act2);
    XCTAssertNil(error);
    XCTAssertEqualObjects(@"CUSTOM", act2.activationType);
    XCTAssertEqualObjects(act2IdentityExp, act2.identityAttributes);
    XCTAssertNil(act2.activationCode);
    XCTAssertEqualObjects(@"Elvis", act2.name);
    XCTAssertTrue([act2 validate:nil]);

    PowerAuthActivation * act3 = [PowerAuthActivation activationWithIdentityAttributes:@{} error:&error];
    XCTAssertNotNil(act3);
    XCTAssertNil(error);
    XCTAssertEqualObjects(@"CUSTOM", act3.activationType);
    XCTAssertEqualObjects(@{}, act3.identityAttributes);
    XCTAssertNil(act3.activationCode);
    XCTAssertNil(act3.name);
    XCTAssertTrue([act3 validate:nil]);

    PowerAuthActivation * act4 = [PowerAuthActivation activationWithIdentityAttributes:@{} name:@"Elvis" error:&error];
    XCTAssertNotNil(act4);
    XCTAssertNil(error);
    XCTAssertEqualObjects(@"CUSTOM", act4.activationType);
    XCTAssertEqualObjects(@{}, act4.identityAttributes);
    XCTAssertNil(act4.activationCode);
    XCTAssertEqualObjects(@"Elvis", act4.name);
    XCTAssertTrue([act4 validate:nil]);
}

- (void) testCustomActivationInvalid
{
    NSError * error = nil;
    NSDictionary<NSString*, NSString*> * nilAttributes = nil;
    PowerAuthActivation * act1 = [PowerAuthActivation activationWithIdentityAttributes:nilAttributes name:nil error:&error];
    XCTAssertNil(act1);
    XCTAssertNotNil(error);
    XCTAssertTrue([PowerAuthErrorDomain isEqualToString:error.domain]);
    XCTAssertEqual(PowerAuthErrorCode_InvalidActivationData, error.code);
    error = nil;
    PowerAuthActivation * act2 = [[PowerAuthActivation activationWithIdentityAttributes:@{ @"username" : @"elvis", @"password" : @"lives" } name:nil error:&error] withAdditionalActivationOtp:@"1234"];
    XCTAssertNotNil(act2);
    XCTAssertNil(error);
    XCTAssertFalse([act2 validate:&error]);
    XCTAssertNotNil(error);
    XCTAssertTrue([PowerAuthErrorDomain isEqualToString:error.domain]);
    XCTAssertEqual(PowerAuthErrorCode_InvalidActivationData, error.code);
}

#pragma mark - Customization

- (void) testObjectCustomization
{
    // Regular
    id expectedCustomAttrs = @{@"isPrimary":@(NO)};
    id expectedExtras = @"FL:123";
    NSError * error = nil;
    PowerAuthActivation * act1 = [[[[PowerAuthActivation activationWithActivationCode:@"VVVVV-VVVVV-VVVVV-VTFVA" name:nil error:&error]
                                    withActivationName:@"foo"]
                                            withExtras:@"FL:123"]
                                  withCustomAttributes:@{@"isPrimary":@(NO)}];
    XCTAssertNotNil(act1);
    XCTAssertNil(error);
    XCTAssertEqualObjects(@"CODE", act1.activationType);
    XCTAssertEqualObjects(@{@"code":@"VVVVV-VVVVV-VVVVV-VTFVA"}, act1.identityAttributes);
    XCTAssertEqualObjects(@"VVVVV-VVVVV-VVVVV-VTFVA", act1.activationCode.activationCode);
    XCTAssertEqualObjects(@"foo", act1.name);
    XCTAssertEqualObjects(expectedExtras, act1.extras);
    XCTAssertEqualObjects(expectedCustomAttrs, act1.customAttributes);
    XCTAssertTrue([act1 validate:nil]);
        
    // Custom
    id act3Identity = @{ @"username" : @"elvis", @"password" : @"lives" };
    id act3IdentityExp = @{ @"username" : @"elvis", @"password" : @"lives" };
    
    PowerAuthActivation * act3 = [[[PowerAuthActivation activationWithIdentityAttributes:act3Identity name:@"Elvis" error:&error]
                                   withExtras:@"FL:123"]
                                  withCustomAttributes:@{@"isPrimary":@(NO)}];
    XCTAssertNotNil(act3);
    XCTAssertNil(error);
    XCTAssertEqualObjects(@"CUSTOM", act3.activationType);
    XCTAssertEqualObjects(act3IdentityExp, act3.identityAttributes);
    XCTAssertNil(act3.activationCode);
    XCTAssertEqualObjects(@"Elvis", act3.name);
    XCTAssertEqualObjects(expectedExtras, act3.extras);
    XCTAssertEqualObjects(expectedCustomAttrs, act3.customAttributes);
    XCTAssertTrue([act3 validate:nil]);
}

#pragma mark - Empty identity attributes protocol version check

- (void) testCustomActivationEmptyIdentityAttributesOnlyForV4
{
    // SDK config with LEGACY_P256 + EC_P384 master server public keys (valid for both V3 and V4 EC_P384)
    NSString * goodSdkConfig =
        @"ARDDj6EB6iAUtNmNxKM/BsbaEEs5bP+yVmyjfhQDoox3LDwCAUEEQQ7CWNKAi0EgCfOvd/srfqz4"
        @"oqhTMLwsT4r7sPLRfqICRw9cCMs/Uoo/F2rIz+KKEcBxbnH9bMk8Ju3K1wmjbAJhBCkhOMEqwc7S"
        @"Zu1TmIt8iKf8tnU+ERNynIa8tZliWwyWgirOngqprNEDKig0Ch3D0HWqeIaKsLNiDS3mrJCiZFBd"
        @"nRQf3t4qGazxNcW7cPq6ye0OGHPGHh0/Ph9FH6Lrmw==";

    NSError * error = nil;
    PowerAuthActivation * emptyActivation = [PowerAuthActivation activationWithIdentityAttributes:@{} error:&error];
    XCTAssertNotNil(emptyActivation);
    XCTAssertNil(error);

    // V3 should reject empty identityAttributes
    PowerAuthConfiguration * configV3 = [[PowerAuthConfiguration alloc] initWithInstanceId:@"com.wultra.test.emptyIdentity.v3"
                                                                           baseEndpointUrl:@"http://127.0.0.1:1"
                                                                             configuration:goodSdkConfig];
    configV3.algorithm = PowerAuthAlgorithm_LEGACY_P256;
    PowerAuthSDK * sdkV3 = [[PowerAuthSDK alloc] initWithConfiguration:configV3 error:&error];
    XCTAssertNotNil(sdkV3);
    XCTAssertNil(error);
    [sdkV3 removeActivationLocal];

    __block NSError * v3Error = nil;
    __block PowerAuthActivationResult * v3Result = nil;
    id<PowerAuthOperationTask> taskV3 = [sdkV3 createActivation:emptyActivation callback:^(PowerAuthActivationResult * result, NSError * err) {
        v3Result = result;
        v3Error = err;
    }];
    XCTAssertNil(taskV3);
    XCTAssertNil(v3Result);
    XCTAssertNotNil(v3Error);
    XCTAssertTrue([PowerAuthErrorDomain isEqualToString:v3Error.domain]);
    XCTAssertEqual(PowerAuthErrorCode_InvalidActivationData, v3Error.code);
    XCTAssertFalse(sdkV3.hasPendingActivation);

    // V4 should accept empty identityAttributes
    PowerAuthConfiguration * configV4 = [[PowerAuthConfiguration alloc] initWithInstanceId:@"com.wultra.test.emptyIdentity.v4"
                                                                           baseEndpointUrl:@"http://127.0.0.1:1"
                                                                             configuration:goodSdkConfig];
    configV4.algorithm = PowerAuthAlgorithm_EC_P384;
    PowerAuthSDK * sdkV4 = [[PowerAuthSDK alloc] initWithConfiguration:configV4 error:&error];
    XCTAssertNotNil(sdkV4);
    XCTAssertNil(error);
    [sdkV4 removeActivationLocal];

    id<PowerAuthOperationTask> taskV4 = [sdkV4 createActivation:emptyActivation callback:^(PowerAuthActivationResult * result, NSError * err) {
    }];
    XCTAssertNotNil(taskV4);
    [taskV4 cancel];
    [sdkV4 removeActivationLocal];
}

@end
