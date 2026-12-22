using System;
using System.Collections.Generic;
using System.Diagnostics.CodeAnalysis;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using ACMESharp.Crypto;
using ACMESharp.Crypto.JOSE;
using ACMESharp.Protocol;
using ACMESharp.Protocol.Resources;

namespace ACMESharp.Authorizations
{
    public partial class AuthorizationDecoder
    {
        /// <summary>
        /// Test if a value is a well-formed ACME challenge token. RFC 8555 section 8
        /// restricts tokens to the base64url alphabet.
        /// </summary>
        /// <param name="value"></param>
        /// <returns></returns>
        public static bool IsAcmeToken(string value) => AcmeTokenRegex().IsMatch(value);

        [GeneratedRegex(@"^[A-Za-z0-9_-]+\z")]
        private static partial Regex AcmeTokenRegex();

        /// <summary>
        /// </summary>
        /// <remarks>
        /// https://tools.ietf.org/html/draft-ietf-acme-acme-12#section-8
        /// </remarks>
        public static IChallengeValidationDetails DecodeChallengeValidation(AcmeAuthorization authz, string challengeType, IJwsTool signer, AccountDetails? account, DirectoryMeta? directoryMeta)
        {
            var challenge = authz.Challenges?.Where(x => x.Type == challengeType).FirstOrDefault();
            if (challenge == default)
            {
                throw new InvalidOperationException($"Challenge type [{challengeType}] not found for given Authorization");
            }
            if (challenge.Token != null && !IsAcmeToken(challenge.Token))
            {
                throw new InvalidOperationException($"The ACME server provided an invalid token for the {challengeType} challenge");
            }
            return challengeType switch
            {
                Dns01ChallengeValidationDetails.Dns01ChallengeType => ResolveChallengeForDns01(authz, challenge, signer),
                DnsPersist01ChallengeValidationDetails.DnsPersist01ChallengeType => ResolveChallengeForDnsPersist01(authz, challenge, signer, account, directoryMeta),
                Http01ChallengeValidationDetails.Http01ChallengeType => ResolveChallengeForHttp01(authz, challenge, signer),
                TlsAlpn01ChallengeValidationDetails.TlsAlpn01ChallengeType => ResolveChallengeForTlsAlpn01(challenge, signer),
                _ => throw new NotImplementedException($"Unknown or unsupported Challenge type [{challengeType}]"),
            };
        }

        /// <summary>
        /// https://datatracker.ietf.org/doc/html/draft-ietf-acme-dns-persist-02#section-10.2
        /// </summary>
        /// <param name="authz"></param>
        /// <param name="c"></param>
        /// <param name="signer"></param>
        /// <param name="account"></param>
        /// <param name="directoryMeta"></param>
        /// <returns></returns>
        /// <exception cref="InvalidOperationException"></exception>
        public static DnsPersist01ChallengeValidationDetails ResolveChallengeForDnsPersist01(AcmeAuthorization authz, AcmeChallenge c, IJwsTool signer, AccountDetails? account, DirectoryMeta? directoryMeta)
        {
            var hashBytes = new List<byte>();
            var domain = $"{authz?.Identifier}";
            hashBytes.Add((byte)domain.Length);
            hashBytes.AddRange(Encoding.ASCII.GetBytes(domain));
            hashBytes.AddRange(JwsHelper.ComputeThumbprint(signer));
            hashBytes.AddRange(Encoding.ASCII.GetBytes(account?.Kid ?? throw new InvalidOperationException("Missing account KID")));

            var sha256hash = SHA256.HashData([.. hashBytes]);
            var hash = Base64Tool.UrlEncode(sha256hash);
            var prefix = directoryMeta?.AccountHashPrefix ?? throw new InvalidOperationException("Missing account hash prefix.");

            return new DnsPersist01ChallengeValidationDetails
            {
                DnsRecordName = $"{DnsPersist01ChallengeValidationDetails.DnsRecordNamePrefix}.{domain}",
                DnsRecordType = DnsPersist01ChallengeValidationDetails.DnsRecordTypeDefault,
                IssuerDomainNames = c?.IssuerDomainNames ?? throw new InvalidOperationException($"Challenge type [{DnsPersist01ChallengeValidationDetails.DnsPersist01ChallengeType}] is missing required IssuerDomainNames property"),
                DnsRecordValue = $"{c.IssuerDomainNames.First()}; accounturi={prefix}sha256/{hash}"
            };
        }

        /// <summary>
        /// </summary>
        /// <remarks>
        /// https://tools.ietf.org/html/draft-ietf-acme-acme-12#section-8.4
        /// </remarks>
        public static Dns01ChallengeValidationDetails ResolveChallengeForDns01(AcmeAuthorization authz, AcmeChallenge challenge, IJwsTool signer)
        {
            var keyAuthzDigested = JwsHelper.ComputeKeyAuthorizationDigest(signer, challenge?.Token);
            return new Dns01ChallengeValidationDetails
            {
                DnsRecordName = $"{Dns01ChallengeValidationDetails.DnsRecordNamePrefix}.{authz.Identifier?.Value}",
                DnsRecordType = Dns01ChallengeValidationDetails.DnsRecordTypeDefault,
                DnsRecordValue = keyAuthzDigested,
            };
        }

        /// <summary>
        /// </summary>
        /// <remarks>
        /// https://tools.ietf.org/html/draft-ietf-acme-acme-12#section-8.3
        /// </remarks>
        public static Http01ChallengeValidationDetails ResolveChallengeForHttp01(
                AcmeAuthorization authz, AcmeChallenge challenge, IJwsTool signer)
        {
            var keyAuthz = JwsHelper.ComputeKeyAuthorization(signer, challenge.Token);

            return new Http01ChallengeValidationDetails
            {
                HttpResourceUrl = $@"http://{authz.Identifier?.Value}/{Http01ChallengeValidationDetails.HttpPathPrefix}/{challenge.Token}",
                HttpResourceName = $@"{challenge.Token}",
                HttpResourceContentType = Http01ChallengeValidationDetails.HttpResourceContentTypeDefault,
                HttpResourceValue = keyAuthz,
            };
        }

        /// <summary>
        /// </summary>
        /// <remarks>
        /// https://tools.ietf.org/html/draft-ietf-acme-tls-alpn-05
        /// </remarks>
        public static TlsAlpn01ChallengeValidationDetails ResolveChallengeForTlsAlpn01(AcmeChallenge challenge, IJwsTool signer)
        {
            var keyAuthz = JwsHelper.ComputeKeyAuthorization(signer, challenge.Token);
            return new TlsAlpn01ChallengeValidationDetails
            {
                TokenValue = keyAuthz,
            };
        }
    }
}