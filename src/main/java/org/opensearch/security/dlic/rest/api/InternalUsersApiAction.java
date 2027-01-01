/*
 * SPDX-License-Identifier: Apache-2.0
 *
 * The OpenSearch Contributors require contributions made to
 * this file be licensed under the Apache-2.0 license or a
 * compatible open source license.
 *
 * Modifications Copyright OpenSearch Contributors. See
 * GitHub history for details.
 */

package org.opensearch.security.dlic.rest.api;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import com.google.common.collect.ImmutableList;
import com.google.common.collect.ImmutableMap;

import org.opensearch.cluster.service.ClusterService;
import org.opensearch.common.inject.Inject;
import org.opensearch.common.settings.Settings;
import org.opensearch.core.common.Strings;
import org.opensearch.core.rest.RestStatus;
import org.opensearch.rest.RestRequest;
import org.opensearch.rest.RestRequest.Method;
import org.opensearch.security.dlic.rest.validation.EndpointValidator;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator.DataType;
import org.opensearch.security.dlic.rest.validation.RequestContentValidator.FieldConfiguration;
import org.opensearch.security.dlic.rest.validation.ValidationResult;
import org.opensearch.security.hasher.PasswordHasher;
import org.opensearch.security.securityconf.Hashed;
import org.opensearch.security.securityconf.impl.CType;
import org.opensearch.security.support.SecurityJsonNode;
import org.opensearch.security.support.WildcardMatcher;
import org.opensearch.threadpool.ThreadPool;

import tools.jackson.databind.node.ObjectNode;

import static org.opensearch.security.dlic.rest.api.Responses.badRequestMessage;
import static org.opensearch.security.dlic.rest.api.Responses.payload;
import static org.opensearch.security.dlic.rest.support.Utils.OPENDISTRO_API_DEPRECATION_MESSAGE;
import static org.opensearch.security.dlic.rest.support.Utils.addLegacyRoutesPrefix;
import static org.opensearch.security.dlic.rest.support.Utils.addRoutesPrefix;

public class InternalUsersApiAction extends AbstractApiAction {

    private static final String RESTRICTED_CHARACTER_USE_MESSAGE =
        "The account name must not contain ':', '*' or '?', and must not start and end with '/'.";

    private final PasswordHasher passwordHasher;

    public static final List<String> RESTRICTED_FROM_USERNAME = ImmutableList.of(
        ":" // Not allowed in basic auth, see https://stackoverflow.com/a/33391003/533057
    );

    private static final List<Route> routes = addRoutesPrefix(
        ImmutableList.of(
            new Route(Method.GET, "/user/{name}"),
            new Route(Method.GET, "/user"),
            new Route(Method.DELETE, "/user/{name}"),
            new Route(Method.PUT, "/user/{name}"),

            // corrected mapping, introduced in OpenSearch Security
            new Route(Method.GET, "/internalusers/{name}"),
            new Route(Method.GET, "/internalusers"),
            new Route(Method.DELETE, "/internalusers/{name}"),
            new Route(Method.PUT, "/internalusers/{name}"),
            new Route(Method.PATCH, "/internalusers"),
            new Route(Method.PATCH, "/internalusers/{name}")
        )
    );

    private static final List<DeprecatedRoute> deprecatedRoutes = addLegacyRoutesPrefix(
        ImmutableList.of(
            new DeprecatedRoute(Method.GET, "/user/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.GET, "/user", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.DELETE, "/user/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PUT, "/user/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),

            // corrected mapping, introduced in OpenSearch Security
            new DeprecatedRoute(Method.GET, "/internalusers/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.GET, "/internalusers", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.DELETE, "/internalusers/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PUT, "/internalusers/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PATCH, "/internalusers", OPENDISTRO_API_DEPRECATION_MESSAGE),
            new DeprecatedRoute(Method.PATCH, "/internalusers/{name}", OPENDISTRO_API_DEPRECATION_MESSAGE)
        )
    );

    @Inject
    public InternalUsersApiAction(
        final ClusterService clusterService,
        final ThreadPool threadPool,
        final SecurityApiDependencies securityApiDependencies,
        final PasswordHasher passwordHasher
    ) {
        super(Endpoint.INTERNALUSERS, clusterService, threadPool, securityApiDependencies);
        this.requestHandlersBuilder.configureRequestHandlers(this::internalUsersApiRequestHandlers);
        this.passwordHasher = passwordHasher;
    }

    @Override
    public List<Route> routes() {
        return routes;
    }

    @Override
    public List<DeprecatedRoute> deprecatedRoutes() {
        return deprecatedRoutes;
    }

    @Override
    protected CType<?> getConfigType() {
        return CType.INTERNALUSERS;
    }

    @Override
    protected boolean supportsAsync() {
        return true;
    }

    private void internalUsersApiRequestHandlers(RequestHandler.RequestHandlersBuilder requestHandlersBuilder) {
        requestHandlersBuilder.onChangeRequest(Method.PATCH, this::processPatchRequest)
            .onChangeRequest(
                Method.PUT,
                request -> endpointValidator.withRequiredEntityName(nameParam(request))
                    .map(username -> loadConfigurationWithEntityContent(username, request))
                    .map(endpointValidator::isAllowedToChangeImmutableEntity)
                    .map(this::validateSecurityRoles)
                    .map(sc -> preparePut(request, sc))
                    .map(this::addEntityToConfig)
            );
    }

    ValidationResult<SecurityConfiguration> validateSecurityRoles(final SecurityConfiguration securityConfiguration) throws IOException {
        // check here that all roles are not hidden and all mappings are mutable (not static, reserved or hidden)
        return loadConfiguration(CType.ROLES, false, false).map(
            rolesConfiguration -> loadConfiguration(CType.ROLESMAPPING, false, false).map(roleMappingsConfiguration -> {
                final var contentAsNode = (ObjectNode) securityConfiguration.requestContent();
                final var securityJsonNode = new SecurityJsonNode(contentAsNode);
                var securityRoles = securityJsonNode.get("opendistro_security_roles").asList();
                securityRoles = securityRoles == null ? List.of() : securityRoles;
                final var rolesValid = endpointValidator.validateRoles(securityRoles, rolesConfiguration);
                if (!rolesValid.isValid()) {
                    return ValidationResult.error(rolesValid.status(), rolesValid.errorMessage());
                }
                for (final var role : securityRoles) {
                    final var roleMappingValid = endpointValidator.isAllowedToChangeImmutableEntity(
                        SecurityConfiguration.of(role, roleMappingsConfiguration)
                    );
                    if (!roleMappingValid.isValid()) {
                        return ValidationResult.error(roleMappingValid.status(), roleMappingValid.errorMessage());
                    }
                }
                return ValidationResult.success(securityConfiguration);
            })
        );
    }

    static Optional<String> restrictedFromUsername(final String accountName) {
        final var decodedName = URLDecoder.decode(accountName, StandardCharsets.UTF_8);
        // Role mapping "users" entries are WildcardMatcher patterns: a name that is not an exact pattern would match other users.
        if (RESTRICTED_FROM_USERNAME.stream().anyMatch(decodedName::contains) || !WildcardMatcher.isExactPattern(decodedName)) {
            return Optional.of(RESTRICTED_CHARACTER_USE_MESSAGE);
        }
        return Optional.empty();
    }

    // PUT validates role references before password processing. PATCH validates them after applying the patch.
    private ValidationResult<SecurityConfiguration> preparePut(RestRequest request, SecurityConfiguration sc) {
        final var content = (ObjectNode) sc.requestContent();
        if (request.hasParam("attributes")) {
            content.put("attributes", request.param("attributes"));
        }
        if (request.hasParam("enabled")) {
            content.put("enabled", request.param("enabled"));
        }
        return prepareUser(sc, Method.PUT);
    }

    private ValidationResult<SecurityConfiguration> prepareUser(SecurityConfiguration sc, Method method) {
        final var username = sc.entityName();
        final var restriction = restrictedFromUsername(username);
        if (restriction.isPresent()) {
            return ValidationResult.error(RestStatus.BAD_REQUEST, badRequestMessage(restriction.get()));
        }

        final var content = (ObjectNode) sc.requestContent();
        // A validated password takes precedence over a supplied hash.
        if (content.has("password")) {
            final var password = content.remove("password").asText();
            content.put("hash", passwordHasher.hash(password.toCharArray()));
        }
        if (content.hasNonNull("hash") == false) {
            if (sc.entityExists()) {
                final var hash = ((Hashed) sc.configuration().getCEntry(username)).getHash();
                if (Strings.isNullOrEmpty(hash)) {
                    final var status = method == Method.PUT ? RestStatus.BAD_REQUEST : RestStatus.INTERNAL_SERVER_ERROR;
                    return ValidationResult.error(
                        status,
                        payload(status, "Existing user " + username + " has no password, and no new password or hash was specified.")
                    );
                }
                content.put("hash", hash);
            } else if (method == Method.PUT) {
                return ValidationResult.error(
                    RestStatus.BAD_REQUEST,
                    badRequestMessage("Please specify either 'hash' or 'password' when creating a new internal user.")
                );
            }
        }
        return ValidationResult.success(sc);
    }

    @Override
    protected EndpointValidator createEndpointValidator() {
        return new EndpointValidator() {
            @Override
            public Endpoint endpoint() {
                return endpoint;
            }

            @Override
            public RestApiAuthorizationEvaluator restApiAuthorizationEvaluator() {
                return securityApiDependencies.restApiAuthorizationEvaluator();
            }

            @Override
            public ValidationResult<SecurityConfiguration> onConfigChange(SecurityConfiguration securityConfiguration) throws IOException {
                return EndpointValidator.super.onConfigChange(securityConfiguration).map(sc -> prepareUser(sc, Method.PATCH))
                    .map(InternalUsersApiAction.this::validateSecurityRoles);
            }

            @Override
            public RequestContentValidator createRequestContentValidator(Object... params) {
                return RequestContentValidator.of(new RequestContentValidator.ValidationContext() {
                    @Override
                    public Object[] params() {
                        return params;
                    }

                    @Override
                    public Settings settings() {
                        return securityApiDependencies.settings();
                    }

                    @Override
                    public Map<String, RequestContentValidator.FieldConfiguration> allowedKeys() {
                        final ImmutableMap.Builder<String, FieldConfiguration> allowedKeys = ImmutableMap.builder();
                        if (isCurrentUserAdmin()) {
                            allowedKeys.put("hidden", FieldConfiguration.of(DataType.BOOLEAN));
                            allowedKeys.put("reserved", FieldConfiguration.of(DataType.BOOLEAN));
                        }
                        return allowedKeys.put("backend_roles", FieldConfiguration.of(DataType.ARRAY))
                            .put("attributes", FieldConfiguration.of(DataType.OBJECT))
                            .put("description", FieldConfiguration.of(DataType.STRING))
                            .put("opendistro_security_roles", FieldConfiguration.of(DataType.ARRAY))
                            .put("hash", FieldConfiguration.of(DataType.STRING))
                            .put("password", FieldConfiguration.of(DataType.STRING))
                            .build();
                    }
                });
            }
        };
    }

}
