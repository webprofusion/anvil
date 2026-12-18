using System;
using System.Linq;
using System.Net;

namespace Certify.ACME.Anvil.Acme
{
    /// <summary>
    /// 
    /// </summary>
    /// <typeparam name="T"></typeparam>
    public class AcmeHttpResponse<T>
    {
        /// <summary>
        /// Initializes a new instance of the <see cref="AcmeHttpResponse{T}"/> class.
        /// </summary>
        /// <param name="location">The location.</param>
        /// <param name="resource">The resource.</param>
        /// <param name="links">The links.</param>
        /// <param name="error">The error.</param>
        /// <param name="retryAfter">The retryAfter delay in seconds.</param>
        /// <param name="statusCode">The HTTP status code.</param>
        public AcmeHttpResponse(Uri location, T resource, ILookup<string, Uri> links, AcmeError error, int retryAfter = 0, HttpStatusCode statusCode = HttpStatusCode.OK)
        {
            Location = location;
            Resource = resource;
            Links = links;
            Error = error;
            RetryAfter = retryAfter;
            StatusCode = statusCode;
        }

        /// <summary>
        /// Gets the location.
        /// </summary>
        /// <value>
        /// The location.
        /// </value>
        public Uri Location { get; }

        /// <summary>
        /// Gets the resource.
        /// </summary>
        /// <value>
        /// The resource.
        /// </value>
        public T Resource { get; }

        /// <summary>
        /// Gets the links.
        /// </summary>
        /// <value>
        /// The links.
        /// </value>
        public ILookup<string, Uri> Links { get; }

        /// <summary>
        /// Gets the error.
        /// </summary>
        /// <value>
        /// The error.
        /// </value>
        public AcmeError Error { get; }


        /// <summary>
        /// Gets the retry after delay.
        /// </summary>
        /// <value>
        /// The retry after delay (in Seconds).
        /// </value>
        public int RetryAfter { get; }

        /// <summary>
        /// Gets the HTTP status code of the response.
        /// </summary>
        /// <value>
        /// The HTTP status code.
        /// </value>
        public HttpStatusCode StatusCode { get; }
    }

}
