/*
 *  Copyright (c) 2025 WSO2 LLC. (http://www.wso2.com).
 *
 *  WSO2 LLC. licenses this file to you under the Apache License,
 *  Version 2.0 (the "License"); you may not use this file except
 *  in compliance with the License.
 *  You may obtain a copy of the License at
 *
 *  http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing,
 *  software distributed under the License is distributed on an
 *  "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS
 *  OF ANY KIND, either express or implied.  See the License for the
 *  specific language governing permissions and limitations
 *  under the License.
 */

package io.ballerina.stdlib.crypto.compiler.staticcodeanalyzer;

/**
 * Identifies the static code rules of the Ballerina crypto package, which are defined in {@code rules.json}.
 */
public enum CryptoRule {
    AVOID_WEAK_CIPHER_ALGORITHMS(1),
    AVOID_FAST_HASH_ALGORITHMS(2),
    AVOID_HARD_CODED_INITIALIZATION_VECTORS(3),
    AVOID_WEAK_HASH_ALGORITHMS(4),
    AVOID_HARDCODED_KEY_MATERIAL(5),
    AVOID_WEAK_PGP_ALGORITHMS(6),
    ENSURE_PGP_INTEGRITY_CHECK(7),
    AVOID_SHORT_AUTHENTICATION_TAGS(8),
    ENSURE_VERIFICATION_RESULT_USED(9);

    private final int id;

    CryptoRule(int id) {
        this.id = id;
    }

    public int getId() {
        return this.id;
    }
}
