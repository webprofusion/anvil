using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading.Tasks;
using Certify.ACME.Anvil.Acme.Resource;
using Certify.ACME.Anvil.Jws;
using Certify.ACME.Anvil.Properties;

namespace Certify.ACME.Anvil.Acme
{
    /// <summary>
    /// Represents the context for ACME order operations.
    /// </summary>
    /// <seealso cref="Certify.ACME.Anvil.Acme.IOrderContext" />
    internal class OrderContext : EntityContext<Order>, IOrderContext
    {
        private const string AlternateRelation = "alternate";
        private const string OptionalAlternateRelation = "acme-optional-alternate";

        // prefer chains which include certificate properties, otherwise fall back to standard PEM chains
        private const string AcceptedChainFormats = "application/pem-certificate-chain-with-properties, application/pem-certificate-chain;q=0.9";

        public OrderContext(
            IAcmeContext context,
            Uri location)
            : base(context, location)
        {
        }

        /// <summary>
        /// Gets the authorizations for this order.
        /// </summary>
        /// <returns>
        /// The list of authorizations.
        /// </returns>
        public async Task<IEnumerable<IAuthorizationContext>> Authorizations()
        {
            var order = await Resource();
            return order
                .Authorizations?
                .Select(a => new AuthorizationContext(Context, a)) ??
                Enumerable.Empty<IAuthorizationContext>();
        }

        /// <summary>
        /// Finalizes the certificate order.
        /// </summary>
        /// <param name="csr">The CSR in DER.</param>
        /// <returns>
        /// The order finalized.
        /// </returns>
        public async Task<Order> Finalize(byte[] csr)
        {
            var order = await Resource();
            var payload = new Order.Payload { Csr = JwsConvert.ToBase64String(csr) };
            var resp = await Context.HttpClient.Post<Order>(Context, order.Finalize, payload, true);
            return resp.Resource;
        }

        /// <summary>
        /// Downloads the certificate chain in PEM.
        /// <param name="preferredChain">The preferred Root Certificate</param>
        /// </summary>
        /// <returns>The certificate chain in PEM.</returns>
        public Task<CertificateChain> Download(string preferredChain = null) => Download(preferredChain, includeProperties: false);

        /// <summary>
        /// Downloads the certificate chain in PEM, optionally requesting certificate properties.
        /// </summary>
        /// <param name="preferredChain">The preferred Root Certificate</param>
        /// <param name="includeProperties">Whether to request certificate properties via the Accept header.</param>
        /// <returns>The certificate chain in PEM.</returns>
        public async Task<CertificateChain> Download(string preferredChain, bool includeProperties)
        {
            var order = await Resource();

            var retryCount = 5;

            while (order?.Certificate == null && retryCount > 0)
            {
                await Task.Delay(TimeSpan.FromSeconds(Math.Max(RetryAfter, 3)));
                order = await Resource();

                retryCount--;
            }

            if (order?.Certificate == null)
            {
                throw new AcmeException($"The order [status: {order.Status}] does not have a certificate URL. The CA has failed to complete the ACME Order process.");
            }

            var resp = await DownloadChainResponse(order.Certificate, ensureSuccessStatusCode: true, includeProperties);

            var defaultChain = CreateChain(resp);
            if (defaultChain.MatchesPreferredChain(preferredChain) || resp.Links == null)
                return defaultChain;

            foreach (var alternate in resp.Links[AlternateRelation].ToList())
            {
                resp = await DownloadChainResponse(alternate, ensureSuccessStatusCode: false, includeProperties);

                if (resp.Error != null || string.IsNullOrWhiteSpace(resp.Resource))
                {
                    // we already have a usable chain, so an alternate which can't be fetched is only a missed preference
                    continue;
                }

                CertificateChain chain;
                try
                {
                    chain = CreateChain(resp);
                }
                catch (AcmeException)
                {
                    // malformed alternate response; keep looking and fall back to defaultChain if none match
                    continue;
                }

                if (chain.MatchesPreferredChain(preferredChain))
                {
                    // optional alternates belong to the order, so keep any which were only listed with the default chain
                    chain.OptionalAlternates = chain.OptionalAlternates.Union(defaultChain.OptionalAlternates).ToList();
                    return chain;
                }
            }

            return defaultChain;
        }

        /// <summary>
        /// Downloads an optional alternate certificate chain, see <see cref="CertificateChain.OptionalAlternates"/>.
        /// </summary>
        /// <param name="location">The URL of the optional alternate.</param>
        /// <returns>The certificate chain, or when to try again if it is not available yet.</returns>
        public async Task<OptionalCertificateChain> DownloadOptionalAlternate(Uri location)
        {
            var resp = await DownloadChainResponse(location, ensureSuccessStatusCode: true, includeProperties: true);

            return resp.StatusCode == HttpStatusCode.Accepted
                ? new OptionalCertificateChain(null, resp.RetryAfter)
                : new OptionalCertificateChain(CreateChain(resp), 0);
        }

        private async Task<AcmeHttpResponse<string>> DownloadChainResponse(Uri location, bool ensureSuccessStatusCode, bool includeProperties)
        {
            if (!includeProperties)
            {
                return await Context.HttpClient.Post<string>(Context, location, null, ensureSuccessStatusCode);
            }

            var resp = await Context.HttpClient.Post<string>(Context, location, null, false, AcceptedChainFormats);
            if (resp.StatusCode == HttpStatusCode.NotAcceptable)
            {
                // strict servers may reject the draft properties media type; retry without an Accept header
                return await Context.HttpClient.Post<string>(Context, location, null, ensureSuccessStatusCode);
            }

            if (ensureSuccessStatusCode && resp.Error != null)
            {
                throw new AcmeRequestException(
                    string.Format(Strings.ErrorFetchResource, location),
                    resp.Error,
                    resp.RetryAfter);
            }

            return resp;
        }

        private static CertificateChain CreateChain(AcmeHttpResponse<string> response)
        {
            return new CertificateChain(response.Resource)
            {
                OptionalAlternates = response.Links?[OptionalAlternateRelation].Distinct().ToList() ?? new List<Uri>()
            };
        }
    }
}
