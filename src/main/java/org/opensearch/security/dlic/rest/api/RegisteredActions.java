/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.dlic.rest.api;

import java.util.Set;

import org.opensearch.action.ActionModule.DynamicActionRegistry;
import org.opensearch.action.ActionType;
import org.opensearch.common.inject.Inject;
import org.opensearch.security.privileges.PrivilegesEvaluator;

/** Provides current node-local action names after the core registry has been injected. */
public class RegisteredActions {
    private DynamicActionRegistry registry;

    @Inject
    public void initialize(DynamicActionRegistry registry) {
        this.registry = registry;
    }

    boolean isClusterPermission(String name, PrivilegesEvaluator evaluator) {
        // ActionType lookup is name-based. Both keys resolve to the same canonical transport action.
        var action = registry.get(new ActionType<>(name, null));
        if (action == null || action.legacyActionNames().isEmpty()) {
            return evaluator.isClusterPermission(name);
        }
        return evaluator.isClusterPermission(action.actionName, action.legacyActionNames());
    }

    public Set<String> names() {
        return registry.getRegisteredActionNames();
    }
}
