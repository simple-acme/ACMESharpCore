using System;
using System.Linq;
using System.Net;
using System.Net.Sockets;

namespace ACMESharp.Protocol
{
    /// <summary>
    /// The ACME server tells us which addresses to use for the different resources. These may
    /// be on a different host, but should not weaken the connection, or be abused to reach
    /// systems on our own network that the server itself doesn't have access to.
    /// </summary>
    internal static class ServerUri
    {
        private static readonly string[] _internalSuffixes = [".localhost", ".local", ".internal", ".home.arpa"];

        /// <summary>
        /// Throws when the address is not acceptable
        /// </summary>
        /// <param name="baseAddress">Address of the ACME server, as configured by the user</param>
        /// <param name="uri">Address provided by the ACME server</param>
        /// <exception cref="InvalidOperationException"></exception>
        public static void Verify(Uri baseAddress, Uri uri)
        {
            if (uri.Scheme != Uri.UriSchemeHttps &&
                (uri.Scheme != Uri.UriSchemeHttp || baseAddress.Scheme == Uri.UriSchemeHttps))
            {
                throw new InvalidOperationException($"Refused to use {uri.AbsoluteUri} because it's not a secure address");
            }
            if (!string.Equals(uri.IdnHost, baseAddress.IdnHost, StringComparison.OrdinalIgnoreCase) &&
                IsInternal(uri) &&
                !IsInternal(baseAddress))
            {
                throw new InvalidOperationException($"Refused to use {uri.AbsoluteUri} because it's an internal address");
            }
        }

        /// <summary>
        /// Test if the address obviously refers to the local machine or network. Names are
        /// not resolved, because the result may be different for the actual connection.
        /// </summary>
        private static bool IsInternal(Uri uri)
        {
            var host = uri.IdnHost.Trim('[', ']').TrimEnd('.').ToLowerInvariant();
            if (IPAddress.TryParse(host, out var ip))
            {
                return IsInternal(ip);
            }
            return !host.Contains('.') || _internalSuffixes.Any(host.EndsWith);
        }

        private static bool IsInternal(IPAddress ip)
        {
            if (ip.IsIPv4MappedToIPv6)
            {
                ip = ip.MapToIPv4();
            }
            if (ip.AddressFamily == AddressFamily.InterNetworkV6)
            {
                return IPAddress.IsLoopback(ip) ||
                    ip.Equals(IPAddress.IPv6Any) ||
                    ip.IsIPv6LinkLocal ||
                    ip.IsIPv6SiteLocal ||
                    ip.IsIPv6UniqueLocal;
            }
            var bytes = ip.GetAddressBytes();
            return bytes[0] switch
            {
                0 or 10 or 127 => true,
                100 => bytes[1] is >= 64 and <= 127,
                169 => bytes[1] == 254,
                172 => bytes[1] is >= 16 and <= 31,
                192 => bytes[1] == 168,
                _ => false
            };
        }
    }
}
