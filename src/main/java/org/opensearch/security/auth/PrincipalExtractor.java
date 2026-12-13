/*
 * SPDX-License-Identifier: Apache-2.0
 *   Copyright OpenSearch Contributors
 *
 *   Licensed under the Apache License, Version 2.0 (the "License").
 *   You may not use this file except in compliance with the License.
 *   A copy of the License is located at
 *
 *       http://www.apache.org/licenses/LICENSE-2.0
 *
 *   or in the "license" file accompanying this file. This file is distributed
 *   on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either
 *   express or implied. See the License for the specific language governing
 *   permissions and limitations under the License.
 */

package org.opensearch.security.auth;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.rule.attribute_extractor.AttributeExtractor;
import org.opensearch.rule.autotagging.Attribute;
import org.opensearch.security.privileges.PrivilegesEvaluationContext;
import org.opensearch.threadpool.ThreadPool;

/**
 * This class extracts the principal (username and roles) from a request
 */
public class PrincipalExtractor implements AttributeExtractor<String> {
    private static final String PRINCIPAL_TRANSIENT = "_opendistro_security_wlm_principal";

    private final ThreadPool threadPool;

    public PrincipalExtractor(ThreadPool threadPool) {
        this.threadPool = threadPool;
    }

    /** A nested action must not reuse a parent's principal if it bypasses privilege evaluation. */
    public static ThreadContext.StoredContext stashPrincipal(ThreadContext threadContext) {
        return threadContext.newStoredContext(true, List.of(PRINCIPAL_TRANSIENT));
    }

    public static void setPrincipal(ThreadContext threadContext, PrivilegesEvaluationContext context) {
        threadContext.putTransient(PRINCIPAL_TRANSIENT, new Principal(context.getUser().getName(), Set.copyOf(context.getMappedRoles())));
    }

    @Override
    public Attribute getAttribute() {
        return PrincipalAttribute.PRINCIPAL;
    }

    @Override
    public Iterable<String> extract() {
        Principal principal = threadPool.getThreadContext().getTransient(PRINCIPAL_TRANSIENT);
        if (principal == null) {
            return List.of();
        }

        List<String> values = new ArrayList<>(1 + principal.mappedRoles().size());
        values.add(String.join("|", PrincipalAttribute.USERNAME, principal.username()));
        for (String role : principal.mappedRoles()) {
            values.add(String.join("|", PrincipalAttribute.ROLE, role));
        }
        return values;
    }

    @Override
    public LogicalOperator getLogicalOperator() {
        return LogicalOperator.OR;
    }

    private record Principal(String username, Set<String> mappedRoles) {
    }
}
