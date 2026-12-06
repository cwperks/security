/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 */

package org.opensearch.security.spi.resources;

import java.util.Collection;
import java.util.Objects;
import java.util.function.BiConsumer;

import org.opensearch.action.ActionRequest;
import org.opensearch.core.action.ActionListener;

/**
 * Resolves which resources Security should check for one transport action. The resolver must not block and must return
 * every resource ID the action will use. The action must use the same IDs, not resolve them again.
 * Security restores the caller's context before checking permissions, regardless of which context the resolver uses.
 */
public record ResourceAuthorizationRule<Request extends ActionRequest>(String action, Class<Request> requestClass,
    String targetResourceType, BiConsumer<Request, ActionListener<Collection<String>>> resolver) {
    public ResourceAuthorizationRule {
        if (Objects.requireNonNull(action).isBlank() || Objects.requireNonNull(targetResourceType).isBlank()) {
            throw new IllegalArgumentException("Action and target resource type must not be blank");
        }
        Objects.requireNonNull(requestClass);
        Objects.requireNonNull(resolver);
    }

    public void resolveTargetIds(ActionRequest request, ActionListener<Collection<String>> listener) {
        if (requestClass.isInstance(request) == false) {
            listener.onFailure(new IllegalArgumentException("Unexpected request class for resource authorization rule for " + action));
            return;
        }
        resolver.accept(requestClass.cast(request), listener);
    }
}
