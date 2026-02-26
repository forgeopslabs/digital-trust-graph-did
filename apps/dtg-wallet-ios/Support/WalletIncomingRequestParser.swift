import Foundation

enum WalletIncomingRequest: Sendable {
    case oidc4vci(OIDC4VCIOfferContext)
    case oidc4vp(OIDC4VPRequestContext)
}

enum WalletIncomingRequestParser {
    static func parse(_ url: URL) -> WalletIncomingRequest? {
        let parameters = mergedParameters(from: url)

        if let requestURI = nonEmptyValue(for: ["request_uri", "requestUri", "request"], in: parameters)
            ?? inferredRequestURI(from: url)
        {
            return .oidc4vp(
                OIDC4VPRequestContext(
                    id: UUID(),
                    sourceURL: url,
                    requestURI: requestURI,
                    clientID: nonEmptyValue(for: ["client_id", "clientId"], in: parameters),
                    responseURI: nonEmptyValue(for: ["response_uri", "responseUri"], in: parameters),
                    state: nonEmptyValue(for: ["state"], in: parameters),
                    nonce: nonEmptyValue(for: ["nonce"], in: parameters),
                    scope: nonEmptyValue(for: ["scope"], in: parameters),
                    metadata: compactMetadata([
                        "source_scheme": url.scheme,
                        "source_host": url.host,
                        "source_path": url.path,
                        "request_uri": requestURI
                    ])
                )
            )
        }

        let inlineOffer = nonEmptyValue(for: ["credential_offer", "credentialOffer"], in: parameters)
        let credentialOfferURIValue = nonEmptyValue(
            for: ["credential_offer_uri", "credentialOfferUri"],
            in: parameters
        )
        let credentialOfferURI = parsedCredentialOfferURI(
            from: credentialOfferURIValue,
            sourceURL: url
        )

        if inlineOffer != nil || credentialOfferURI != nil {
            let (issuer, credentialConfigurationIDs, grantTypes) = parseOfferMetadata(
                inlineOffer: inlineOffer
            )

            return .oidc4vci(
                OIDC4VCIOfferContext(
                    id: UUID(),
                    sourceURL: url,
                    credentialOfferURI: credentialOfferURI,
                    inlineCredentialOffer: inlineOffer,
                    credentialConfigurationIDs: credentialConfigurationIDs,
                    issuer: issuer,
                    grantTypes: grantTypes,
                    metadata: compactMetadata([
                        "source_scheme": url.scheme,
                        "source_host": url.host,
                        "source_path": url.path,
                        "credential_offer_uri": credentialOfferURI?.absoluteString,
                        "issuer": issuer
                    ])
                )
            )
        }

        if let pathOfferURI = inferredCredentialOfferURI(from: url) {
            return .oidc4vci(
                OIDC4VCIOfferContext(
                    id: UUID(),
                    sourceURL: url,
                    credentialOfferURI: pathOfferURI,
                    inlineCredentialOffer: nil,
                    credentialConfigurationIDs: [],
                    issuer: nil,
                    grantTypes: [],
                    metadata: compactMetadata([
                        "source_scheme": url.scheme,
                        "source_host": url.host,
                        "source_path": url.path,
                        "credential_offer_uri": pathOfferURI.absoluteString
                    ])
                )
            )
        }

        return nil
    }

    private static func mergedParameters(from url: URL) -> [String: String] {
        var values: [String: String] = [:]

        if let components = URLComponents(url: url, resolvingAgainstBaseURL: false) {
            for item in components.queryItems ?? [] where !item.name.isEmpty {
                values[item.name] = decoded(item.value)
            }
        }

        let raw = url.absoluteString
        for name in [
            "request_uri",
            "request",
            "client_id",
            "response_uri",
            "state",
            "nonce",
            "scope",
            "credential_offer_uri",
            "credential_offer"
        ] where values[name] == nil {
            if let value = extractParameter(name: name, fromRawURL: raw) {
                values[name] = value
            }
        }

        return values
    }

    private static func inferredRequestURI(from url: URL) -> String? {
        guard
            let scheme = url.scheme?.lowercased(),
            (scheme == "http" || scheme == "https"),
            url.path.contains("/oidc4vp/request-object")
        else {
            return nil
        }

        return url.absoluteString
    }

    private static func inferredCredentialOfferURI(from url: URL) -> URL? {
        guard
            let scheme = url.scheme?.lowercased(),
            (scheme == "http" || scheme == "https"),
            url.path.contains("/oidc4vci/credential-offers/")
        else {
            return nil
        }

        return url
    }

    private static func parsedCredentialOfferURI(from value: String?, sourceURL: URL) -> URL? {
        if let value, let url = URL(string: value) {
            return url
        }

        return inferredCredentialOfferURI(from: sourceURL)
    }

    private static func parseOfferMetadata(
        inlineOffer: String?
    ) -> (issuer: String?, credentialConfigurationIDs: [String], grantTypes: [OIDC4VCIGrantType]) {
        guard
            let inlineOffer,
            let data = inlineOffer.data(using: .utf8),
            let payload = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        else {
            return (nil, [], [])
        }

        let issuer = payload["credential_issuer"] as? String
        let credentialConfigurationIDs = payload["credential_configuration_ids"] as? [String] ?? []
        let grants = payload["grants"] as? [String: Any] ?? [:]

        var grantTypes: [OIDC4VCIGrantType] = []
        if grants[OIDC4VCIGrantType.preAuthorizedCode.rawValue] != nil {
            grantTypes.append(.preAuthorizedCode)
        }
        if grants[OIDC4VCIGrantType.authorizationCode.rawValue] != nil {
            grantTypes.append(.authorizationCode)
        }

        return (issuer, credentialConfigurationIDs, grantTypes)
    }

    private static func nonEmptyValue(for keys: [String], in values: [String: String]) -> String? {
        for key in keys {
            if let value = values[key]?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
                return value
            }
        }
        return nil
    }

    private static func compactMetadata(_ values: [String: String?]) -> [String: String] {
        values.reduce(into: [String: String]()) { result, element in
            if let value = element.value?.trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty {
                result[element.key] = value
            }
        }
    }

    private static func extractParameter(name: String, fromRawURL raw: String) -> String? {
        guard let range = raw.range(of: "\(name)=") else {
            return nil
        }

        let remainder = raw[range.upperBound...]
        let terminator = remainder.firstIndex(where: { $0 == "&" || $0 == "#" }) ?? raw.endIndex
        return decoded(String(remainder[..<terminator]))
    }

    private static func decoded(_ value: String?) -> String? {
        guard let value else { return nil }
        return value.removingPercentEncoding ?? value
    }
}
