using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Http;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Certify.ACME.Anvil.Acme.Resource;
using Certify.ACME.Anvil.Json;
using Certify.ACME.Anvil.Properties;
using Newtonsoft.Json;

namespace Certify.ACME.Anvil.Acme
{
    /// <summary>
    /// HTTP client handling ACME operations.
    /// </summary>
    /// <seealso cref="Certify.ACME.Anvil.Acme.IAcmeHttpClient" />
    public class AcmeHttpClient : IAcmeHttpClient
    {
        private const string MimeJoseJson = "application/jose+json";

        // RFC 8288 link values, e.g. <https://ca.example/cert/1>;rel="alternate", several can be combined in one header
        private readonly static Regex LinkValue = new Regex(
            @"<(?<uri>[^>]*)>(?:\s*;\s*(?<name>[^\s=;,]+)(?:\s*=\s*(?:""(?<val>[^""]*)""|(?<val>[^"",;\s]*))|(?<val>)))*",
            RegexOptions.Compiled);
        private readonly static ILookup<string, Uri> EmptyLinks = Enumerable.Empty<(string Rel, Uri Uri)>()
            .ToLookup(l => l.Rel, l => l.Uri, StringComparer.OrdinalIgnoreCase);

        private readonly static JsonSerializerSettings jsonSettings = JsonUtil.CreateSettings();
        private readonly static Lazy<HttpClient> SharedHttp = new Lazy<HttpClient>(CreateHttpClient);
        private readonly Lazy<HttpClient> http;

        private Uri newNonceUri;
        private readonly Uri directoryUri;
        private string nonce;

        /// <summary>
        /// Gets the HTTP client.
        /// </summary>
        /// <value>
        /// The HTTP client.
        /// </value>
        private HttpClient Http { get => http.Value; }

        /// <summary>
        /// Creates an instance of HttpClient configured with default settings.
        /// </summary>
        internal static HttpClient CreateHttpClient()
        {
            var client = new HttpClient();
            ConfigureDefaultUserAgentHeader(client);
            return client;
        }

        /// <remarks>
        /// ACME clients MUST send a User-Agent header field, in accordance with
        /// [RFC7231]. This header field SHOULD include the name and version of
        /// the ACME software in addition to the name and version of the
        /// underlying HTTP client software.
        /// </remarks>
        private static void ConfigureDefaultUserAgentHeader(HttpClient client)
        {
            var clientVersion = typeof(AcmeHttpClient).GetTypeInfo().Assembly.GetName().Version;
            var netVersion = Environment.Version;
            lock (client)
            {
                client.DefaultRequestHeaders.UserAgent.ParseAdd($"Certify.ACME.Anvil/{clientVersion} .NET/{netVersion}");
            }
        }

        /// <summary>
        /// Initializes a new instance of the <see cref="AcmeHttpClient" /> class.
        /// </summary>
        /// <param name="directoryUri">The ACME directory URI.</param>
        /// <param name="http">The HTTP.</param>
        /// <exception cref="ArgumentNullException">directoryUri</exception>
        public AcmeHttpClient(Uri directoryUri, HttpClient http = null)
        {
            this.directoryUri = directoryUri;

            if (http != null)
            {
                ConfigureDefaultUserAgentHeader(http);
            }

            this.http = http == null ? SharedHttp : new Lazy<HttpClient>(() => http);
        }

        /// <summary>
        /// Gets the specified URI.
        /// </summary>
        /// <typeparam name="T"></typeparam>
        /// <param name="uri">The URI.</param>
        /// <returns></returns>
        public async Task<AcmeHttpResponse<T>> Get<T>(Uri uri)
        {
            using (var response = await Http.GetAsync(uri))
            {
                return await ProcessResponse<T>(response);
            }
        }

        /// <summary>
        /// Posts the specified URI.
        /// </summary>
        /// <typeparam name="T"></typeparam>
        /// <param name="uri">The URI.</param>
        /// <param name="payload">The payload.</param>
        /// <returns></returns>
        public Task<AcmeHttpResponse<T>> Post<T>(Uri uri, object payload) => Post<T>(uri, payload, null);

        /// <summary>
        /// Posts the specified URI, stating which content types are accepted in the response.
        /// </summary>
        /// <typeparam name="T"></typeparam>
        /// <param name="uri">The URI.</param>
        /// <param name="payload">The payload.</param>
        /// <param name="accept">The Accept header value, or null for none.</param>
        /// <returns></returns>
        public async Task<AcmeHttpResponse<T>> Post<T>(Uri uri, object payload, string accept)
        {
            var payloadJson = JsonConvert.SerializeObject(payload, Formatting.None, jsonSettings);
            var content = new StringContent(payloadJson, Encoding.UTF8, MimeJoseJson);
            // boulder will reject the request if sending charset=utf-8
            content.Headers.ContentType.CharSet = null;
            using (var request = new HttpRequestMessage(HttpMethod.Post, uri) { Content = content })
            {
                if (!string.IsNullOrWhiteSpace(accept))
                {
                    request.Headers.Accept.ParseAdd(accept);
                }

                using (var response = await Http.SendAsync(request))
                {
                    return await ProcessResponse<T>(response);
                }
            }
        }

        /// <summary>
        /// Gets the nonce for next request.
        /// </summary>
        /// <returns>
        /// The nonce.
        /// </returns>
        public async Task<string> ConsumeNonce()
        {
            var nonce = Interlocked.Exchange(ref this.nonce, null);
            while (nonce == null)
            {
                await FetchNonce();
                nonce = Interlocked.Exchange(ref this.nonce, null);
            }

            return nonce;
        }


        private double ExtractRetryAfterHeaderFromResponse(HttpResponseMessage response)
        {
            if (response.Headers.RetryAfter != null)
            {
                var date = response.Headers.RetryAfter.Date;
                var delta = response.Headers.RetryAfter.Delta;
                if (date.HasValue)
                    return Math.Max(0, (date.Value - DateTimeOffset.UtcNow).TotalSeconds);
                else if (delta.HasValue)
                    return delta.Value.TotalSeconds;
            }

            return 0;
        }

        private ILookup<string, Uri> ExtractLinksFromResponse(HttpResponseMessage response)
        {
            if (!response.Headers.TryGetValues("Link", out var headers))
            {
                return EmptyLinks;
            }

            var links = new List<(string Rel, Uri Uri)>();
            var requestUri = response.RequestMessage?.RequestUri;

            foreach (Match link in headers.SelectMany(h => LinkValue.Matches(h).Cast<Match>()))
            {
                var names = link.Groups["name"].Captures;
                var values = link.Groups["val"].Captures;
                string rel = null;
                for (var i = 0; i < names.Count; i++)
                {
                    if (string.Equals(names[i].Value, "rel", StringComparison.OrdinalIgnoreCase))
                    {
                        rel = values[i].Value;
                        break;
                    }
                }

                if (string.IsNullOrWhiteSpace(rel))
                {
                    continue;
                }

                // links can be relative to the URL which was requested
                var isValidUri = requestUri != null
                    ? Uri.TryCreate(requestUri, link.Groups["uri"].Value, out var uri)
                    : Uri.TryCreate(link.Groups["uri"].Value, UriKind.Absolute, out uri);

                if (isValidUri)
                {
                    // one link can have several space separated relations
                    links.AddRange(rel.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries).Select(r => (r, uri)));
                }
            }

            return links.ToLookup(l => l.Rel, l => l.Uri, StringComparer.OrdinalIgnoreCase);
        }

        private async Task<AcmeHttpResponse<T>> ProcessResponse<T>(HttpResponseMessage response)
        {
            var location = response.Headers.Location;
            var resource = default(T);
            var error = default(AcmeError);
            var retryafter = (int)ExtractRetryAfterHeaderFromResponse(response);
            var links = ExtractLinksFromResponse(response);

            if (response.Headers.Contains("Replay-Nonce"))
            {
                nonce = response.Headers.GetValues("Replay-Nonce").Single();
            }

            if (response.IsSuccessStatusCode)
            {
                if (IsJsonMedia(response))
                {
                    var json = await response.Content.ReadAsStringAsync();
                    resource = JsonConvert.DeserializeObject<T>(json);
                }
                else if (typeof(T) == typeof(string))
                {
                    object content = await response.Content.ReadAsStringAsync();
                    resource = (T)content;
                }
            }
            else
            {
                if (IsJsonMedia(response))
                {
                    var json = await response.Content.ReadAsStringAsync();
                    error = JsonConvert.DeserializeObject<AcmeError>(json);
                }
                else
                {
                    if ((int)response.StatusCode == 429)
                    {
                        // error is not JSON format, likely a higher level rate limiter delivering an html response
                        error = new AcmeError();
                        error.Status = response.StatusCode;
                        error.Detail = "Too Many Requests  - request rate limited by Certificate Authority service [auto generated error from status code])";
                        error.Type = "urn:ietf:params:acme:error:rateLimited";
                    }
                    else if ((int)response.StatusCode == 500)
                    {
                        // error is not JSON format, normalize using a generated error instead
                        error = new AcmeError();
                        error.Status = response.StatusCode;
                        error.Detail = "The Certificate Authority service encountered an internal error [auto generated error from status code])";
                        error.Type = "urn:ietf:params:acme:error:serverInternal";
                    }
                    else if ((int)response.StatusCode == 503)
                    {
                        // error is not JSON format, normalize using a generated error instead
                        error = new AcmeError();
                        error.Status = response.StatusCode;
                        error.Detail = "The Certificate Authority service is unavailable [auto generated error from status code])";
                        error.Type = "urn:ietf:params:acme:error:serverInternal";
                    }
                }

                if (error == null)
                {
                    // error response could not be parsed (e.g. a gateway html page or an empty body), normalize using a generated error so the request fails instead of returning no resource
                    var body = await response.Content.ReadAsStringAsync();
                    body = string.Join(" ", (body ?? "").Split((char[])null, StringSplitOptions.RemoveEmptyEntries));
                    if (body.Length > 200)
                    {
                        body = body.Substring(0, 200) + "...";
                    }

                    var mediaType = response.Content?.Headers?.ContentType?.MediaType ?? "none";

                    error = new AcmeError();
                    error.Status = response.StatusCode;
                    error.Detail = $"The Certificate Authority service returned HTTP {(int)response.StatusCode} {response.ReasonPhrase} without a valid ACME error (content type: {mediaType}) [auto generated error from status code]: {body}";
                    error.Type = (int)response.StatusCode >= 500 ? "urn:ietf:params:acme:error:serverInternal" : null;
                }
            }

            return new AcmeHttpResponse<T>(location, resource, links, error, retryafter, response.StatusCode);
        }

        private async Task FetchNonce()
        {
            newNonceUri = newNonceUri ?? (await Get<Directory>(directoryUri)).Resource.NewNonce;
            var response = await Http.SendAsync(new HttpRequestMessage
            {
                RequestUri = newNonceUri,
                Method = HttpMethod.Head,
            });

            if (!response.Headers.TryGetValues("Replay-Nonce", out var values))
            {
                throw new AcmeException(Strings.ErrorFetchNonce);
            }

            nonce = values.FirstOrDefault();
        }

        private static bool IsJsonMedia(HttpResponseMessage response)
        {
            var mediaType = response?.Content?.Headers?.ContentType?.MediaType;

            if (mediaType == null && response?.Content?.Headers != null)
            {
                if (response.Content.Headers.TryGetValues("Content-Type", out var mediaTypes))
                {
                    mediaType = mediaTypes.FirstOrDefault();
                }
            }

            if (mediaType != null && mediaType.StartsWith("application/"))
            {
                return mediaType
                    .Substring("application/".Length)
                    .Split('+')
                    .Any(t => t == "json");
            }

            return false;
        }
    }
}
