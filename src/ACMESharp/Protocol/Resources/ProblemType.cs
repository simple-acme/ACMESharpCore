namespace ACMESharp.Protocol.Resources
{
    /// <summary>
    /// Defines standard ACME errors.
    /// </summary>
    /// <remarks>
    /// https://tools.ietf.org/html/draft-ietf-acme-acme-18#section-6.7
    /// </remarks>
    public enum ProblemType
    {
        Unknown = 0,

        AccountDoesNotExist,
        AlreadyRevoked,
        AlreadyReplaced,
        BadCSR,
        BadNonce,
        BadRevocationReason,
        BadSignatureAlgorithm,
        Caa,
        Conflict,
        Compound,
        Connection,
        Dns,
        ExternalAccountRequired,
        IncorrectResponse,
        InvalidContact,
        Malformed,
        RateLimited,
        RejectedIdentifier,
        ServerInternal,
        Tls,
        Unauthorized,
        UnsupportedContact,
        UnsupportedIdentifier,
        UserActionRequired,
        OrderNotReady,
    }
}