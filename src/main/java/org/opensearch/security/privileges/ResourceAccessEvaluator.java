/*
 * Copyright OpenSearch Contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 */

package org.opensearch.security.privileges;

import java.util.Collection;
import java.util.List;
import java.util.function.Supplier;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import org.opensearch.action.ActionRequest;
import org.opensearch.action.DocRequest;
import org.opensearch.action.DocWriteRequest;
import org.opensearch.action.get.GetRequest;
import org.opensearch.action.support.ContextPreservingActionListener;
import org.opensearch.common.util.concurrent.ThreadContext;
import org.opensearch.core.action.ActionListener;
import org.opensearch.core.common.Strings;
import org.opensearch.security.resources.ResourceAccessHandler;
import org.opensearch.security.resources.ResourcePluginInfo;
import org.opensearch.security.setting.OpensearchDynamicSetting;
import org.opensearch.security.spi.resources.GatingResourceResolver;
import org.opensearch.security.spi.resources.MultiResourceRequest;

/**
 * Evaluates access to resources. The resource plugins must register the indices which hold resource information.
 *
 * It is separate from normal index access evaluation and takes into account access-levels defined when sharing a resource.
 * For example, a user with no roles associated at all, will still be able to access a resource if shared with.
 *
 * Resource could be shared at multiple access levels, and the access will be evaluated for the level it is shared at
 * regardless of the actions associated with the roles, if any, mapped to the user.
 *
 * NOTE: It is recommended to keep system index protection on, and this evaluator assumes that it is.
 * Without it, normal users with index permission may be able to modify the sharing records directly.
 *
 */
public class ResourceAccessEvaluator {
    private static final Logger log = LogManager.getLogger(ResourceAccessEvaluator.class);

    private final ResourcePluginInfo resourcePluginInfo;
    private final ResourceAccessHandler resourceAccessHandler;

    private final OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting;
    private final OpensearchDynamicSetting<List<String>> protectedResourceTypesSetting;
    private final ThreadContext threadContext;

    public ResourceAccessEvaluator(
        ResourcePluginInfo resourcePluginInfo,
        ResourceAccessHandler resourceAccessHandler,
        final OpensearchDynamicSetting<Boolean> resourceSharingEnabledSetting,
        final OpensearchDynamicSetting<List<String>> protectedResourceTypesSetting,
        final ThreadContext threadContext
    ) {
        this.threadContext = threadContext;
        this.resourcePluginInfo = resourcePluginInfo;
        this.resourceAccessHandler = resourceAccessHandler;
        this.resourceSharingEnabledSetting = resourceSharingEnabledSetting;
        this.protectedResourceTypesSetting = protectedResourceTypesSetting;
    }

    public boolean shouldEvaluate(ActionRequest request) {
        return selectTarget(request) != null;
    }

    /**
     * Selects the resource the request names or the resolver that will find its governing resource.
     * Returns {@code null} to leave the request to regular authorization.
     */
    public AuthorizationTarget selectTarget(ActionRequest request) {
        final boolean sharingEnabled = resourceSharingEnabledSetting.getDynamicSettingValue();
        final List<String> protectedTypes = protectedResourceTypesSetting.getDynamicSettingValue();
        // Direct document reads and writes are index actions, even when they touch a plugin's resource index.
        if (!sharingEnabled || request instanceof GetRequest || request instanceof DocWriteRequest<?>) {
            return null;
        }

        final ResourceRequest incoming = resourceRequest(request);
        if (incoming == null) {
            return null;
        }

        final GatingResourceResolver resolver = resourcePluginInfo.gatingResolver(incoming.type());
        if (resolver == null) {
            return selectNamedResource(incoming, protectedTypes);
        }

        // The governing resource determines eligibility. A create may not have its own ID or use a resource index.
        final String governingType = resolver.gatingResourceType();
        return protectedTypes.contains(governingType) ? new GoverningResource(incoming, resolver, governingType) : null;
    }

    private NamedResource selectNamedResource(ResourceRequest request, List<String> protectedTypes) {
        if (request.ids().isEmpty()) {
            log.debug("Request carries no resource id, request is of type {}", request.actionRequest().getClass().getName());
            return null;
        }
        if (!resourcePluginInfo.getResourceIndicesForProtectedTypes().contains(request.index())) {
            log.debug("Request index {} is not a protected resource index", request.index());
            return null;
        }

        return protectedTypes.contains(request.type()) ? new NamedResource(request.reference()) : null;
    }

    /**
     * Checks resource-sharing permissions rather than role permissions. Every named or resolved resource must grant
     * the action. This does not replace any separate permission needed to create a resource.
     */
    public void evaluateAsync(AuthorizationTarget target, String action, ActionListener<Evaluation> listener) {
        log.debug("Evaluating resource access");

        switch (target) {
            case NamedResource named -> checkPermission(named.resource(), action, listener);
            case GoverningResource governing -> resolveAndCheck(governing, action, listener);
        }
    }

    private void resolveAndCheck(GoverningResource target, String action, ActionListener<Evaluation> listener) {
        // Resolution may run as the plugin, but the permission check and the action must run as the caller.
        final Supplier<ThreadContext.StoredContext> callerContext = threadContext.newRestorableContext(true);
        final ResourceRequest incoming = target.request();
        final ActionListener<Collection<String>> onResolution = ActionListener.wrap(
            ids -> checkResolvedResources(target, ids, action, listener),
            e -> {
                log.debug("Failed to resolve the governing resource for request type {}: {}", incoming.type(), e.getMessage());
                listener.onResponse(denied(action, incoming.reference()));
            }
        );
        target.resolver()
            .resolveGatingResourceIds(incoming.actionRequest(), new ContextPreservingActionListener<>(callerContext, onResolution));
    }

    private void checkResolvedResources(
        GoverningResource target,
        Collection<String> resolvedIds,
        String action,
        ActionListener<Evaluation> listener
    ) {
        final String governingType = target.governingType();
        // A missing resolved id means one item is still unauthorized; dropping it would check only the other items.
        if (resolvedIds == null || resolvedIds.isEmpty() || resolvedIds.stream().anyMatch(Strings::isNullOrEmpty)) {
            log.debug(
                "No governing resource of type {} resolved for some item of request type {}; action {} is not allowed",
                governingType,
                target.request().type(),
                action
            );
            listener.onResponse(denied(action, target.request().reference()));
            return;
        }

        final AuthorizedResource governingResources = new AuthorizedResource(
            governingType,
            resolvedIds.stream().distinct().toList(),
            resourcePluginInfo.indexByType(governingType)
        );
        checkPermission(governingResources, action, listener);
    }

    private static Evaluation denied(String action, AuthorizedResource auditResource) {
        return new Evaluation(PrivilegesEvaluatorResponse.insufficient(action), auditResource);
    }

    private void checkPermission(AuthorizedResource resource, String action, ActionListener<Evaluation> listener) {
        resourceAccessHandler.hasPermission(resource.ids(), resource.type(), action, ActionListener.wrap(hasAccess -> {
            listener.onResponse(hasAccess ? new Evaluation(PrivilegesEvaluatorResponse.ok(), resource) : denied(action, resource));
        }, e -> listener.onResponse(denied(action, resource))));
    }

    /**
     * An authorization decision and the resource reference to audit. For a resolver-based check, audit the resolved
     * resources. If resolution fails, audit the incoming reference so the denial still leaves a record.
     *
     * @param response the evaluation outcome
     * @param resource the resources whose sharing records decided it
     */
    public record Evaluation(PrivilegesEvaluatorResponse response, AuthorizedResource resource) {
    }

    /**
     * Resources as the audit trail refers to them: one type and index, and the ids decided on.
     *
     * @param type  the shareable resource type
     * @param ids   the resource ids, empty when a request names none and nothing was resolved for it
     * @param index the index holding the resources
     */
    public record AuthorizedResource(String type, List<String> ids, String index) {
    }

    public sealed interface AuthorizationTarget permits NamedResource, GoverningResource {}

    private record NamedResource(AuthorizedResource resource) implements AuthorizationTarget {
    }

    private record GoverningResource(ResourceRequest request, GatingResourceResolver resolver, String governingType)
        implements
            AuthorizationTarget {
    }

    /**
     * The index, type and resource ids a request names, normalized from either interface a plugin may implement:
     * {@link DocRequest}, which names one id, or {@link MultiResourceRequest}, which names several. Everything past this
     * point treats the two the same way, so neither interface has to pretend to be the other.
     *
     * @param actionRequest the originating request, handed to a {@link GatingResourceResolver} so it can read whichever field
     *                links to the resource that governs it; a gated request may name no resource of its own
     * @param index   the index holding the resources
     * @param type    the reported type, either a shareable resource type or a resolver dispatch key
     * @param ids     the ids the request names, if any
     */
    public record ResourceRequest(ActionRequest actionRequest, String index, String type, List<String> ids) {
        private AuthorizedResource reference() {
            return new AuthorizedResource(type, ids, index);
        }
    }

    /**
     * Normalizes a request into the resources it names, dropping blank ids. A blank id names no resource, so dropping it
     * leaves the rest to be authorized: disqualifying the whole request instead would send a real id to the regular
     * evaluator alongside the blank one, which is a way past resource evaluation for the id that does exist. A request
     * left with no id at all still falls through, which is what a request meaning "all resources" relies on.
     *
     * @param request the request being evaluated
     * @return the index, type and ids the request names, or null if it names no resource at all
     */
    public static ResourceRequest resourceRequest(final ActionRequest request) {
        if (request instanceof MultiResourceRequest multiResourceRequest) {
            Collection<String> ids = multiResourceRequest.ids();
            return new ResourceRequest(
                request,
                multiResourceRequest.index(),
                multiResourceRequest.type(),
                ids == null ? List.of() : ids.stream().filter(id -> !Strings.isNullOrEmpty(id)).distinct().toList()
            );
        }
        if (request instanceof DocRequest docRequest) {
            List<String> ids = Strings.isNullOrEmpty(docRequest.id()) ? List.of() : List.of(docRequest.id());
            return new ResourceRequest(request, docRequest.index(), docRequest.type(), ids);
        }
        return null;
    }

}
