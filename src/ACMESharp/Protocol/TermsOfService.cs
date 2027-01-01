using System;
using System.Globalization;
using System.IO;

namespace ACMESharp.Protocol
{
    /// <summary>
    /// Terms of Service document downloaded from the ACME server
    /// </summary>
    /// <param name="url">Address that the document was downloaded from</param>
    /// <param name="serverFileName">File name provided by the server, if any</param>
    /// <param name="mediaType">Content type provided by the server, if any</param>
    /// <param name="content">Raw content of the document</param>
    public class TermsOfService(Uri url, string? serverFileName, string? mediaType, byte[] content)
    {
        /// <summary>
        /// Address that the document was downloaded from
        /// </summary>
        public Uri Url { get; } = url;

        /// <summary>
        /// Raw content of the document
        /// </summary>
        public byte[] Content { get; } = content;

        /// <summary>
        /// Web pages are saved as plain text, because opening them from the
        /// local disk would run code provided by the server.
        /// </summary>
        public bool IsHtml { get; } = GetExtension(url, serverFileName, mediaType) == ".html";

        /// <summary>
        /// Name that can be used to save the document. The server gets no say in
        /// this, except for the choice between a limited set of document types.
        /// Null when the type of document is not supported.
        /// </summary>
        public string? FileName { get; } = GetFileName(url, serverFileName, mediaType);

        private static string? GetFileName(Uri url, string? serverFileName, string? mediaType)
        {
            var extension = GetExtension(url, serverFileName, mediaType);
            if (extension == ".html")
            {
                extension = ".txt";
            }
            return extension == null ?
                null :
                $"terms-of-service-{DateTime.Now.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}{extension}";
        }

        private static string? GetExtension(Uri url, string? serverFileName, string? mediaType)
        {
            if (string.IsNullOrEmpty(serverFileName))
            {
                serverFileName = url.AbsolutePath;
            }

            // Name from the header may be surrounded by quotes
            var extension = Path.GetExtension(serverFileName.Trim('"')).ToLowerInvariant();
            if (extension is not (".txt" or ".html" or ".pdf"))
            {
                // Many addresses do not include a file name
                extension = mediaType?.ToLowerInvariant() switch
                {
                    "text/plain" => ".txt",
                    "text/html" => ".html",
                    "application/pdf" => ".pdf",
                    _ => null
                };
            }
            return extension;
        }
    }
}
