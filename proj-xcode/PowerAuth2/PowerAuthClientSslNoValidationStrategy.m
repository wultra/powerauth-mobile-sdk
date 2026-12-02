/**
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

#import "PowerAuthClientSslNoValidationStrategy.h"
#import "PowerAuthLog.h"

@implementation PowerAuthClientSslNoValidationStrategy

- (void) validateSslForSession:(nonnull NSURLSession *)session
                     challenge:(nonnull NSURLAuthenticationChallenge *)challenge
             completionHandler:(void (^ _Nonnull)(NSURLSessionAuthChallengeDisposition, NSURLCredential * _Nullable))completionHandler
{
    // Allow any SSL certificate
    PowerAuthCriticalWarning(@"SSL validation is disabled. This code must not be present in production!");
    SecTrustRef serverTrust = challenge.protectionSpace.serverTrust;
    if (serverTrust) {
        NSURLCredential *credential = [NSURLCredential credentialForTrust:serverTrust];
        completionHandler(NSURLSessionAuthChallengeUseCredential, credential);
    } else {
        completionHandler(NSURLSessionAuthChallengeCancelAuthenticationChallenge, nil);
    }
}

@end
