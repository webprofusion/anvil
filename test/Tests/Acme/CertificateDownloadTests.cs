using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading;
using System.Threading.Tasks;
using Certify.ACME.Anvil.Acme.Resource;
using Certify.ACME.Anvil.Json;
using Certify.ACME.Anvil.Tests;
using Newtonsoft.Json;
using Xunit;

namespace Certify.ACME.Anvil.Acme
{
    /// <summary>
    /// Certificate download using the real HTTP client, including the Merkle Tree Certificate extensions
    /// (draft-ietf-plants-merkle-tree-certs, section 9)
    /// </summary>
    public class CertificateDownloadTests
    {
        private const string PropertiesPem = "-----BEGIN CERTIFICATE PROPERTIES-----\nACYAAAAEgf1ZAQABABoAGAmRC5ELAgJkgUgNgf1Zgf1ZAwMqgGSBSA==\n-----END CERTIFICATE PROPERTIES-----";
        private const string WithProperties = "application/pem-certificate-chain-with-properties";

        private static readonly Uri OrderLoc = new Uri("http://acme.d/order/1");
        private static readonly Uri CertLoc = new Uri("http://acme.d/cert/1");
        private static readonly Uri OptionalLoc = new Uri("http://acme.d/cert/1/landmark");

        private static readonly string DefaultPem = File.ReadAllText("./Data/defaultLeaf.pem").Trim();
        private static readonly string AlternatePem = File.ReadAllText("./Data/alternateLeaf.pem").Trim();

        private class CertServer : HttpMessageHandler
        {
            public Dictionary<string, Func<HttpResponseMessage>> Responses { get; } = new Dictionary<string, Func<HttpResponseMessage>>();
            public Dictionary<string, string> AcceptHeaders { get; } = new Dictionary<string, string>();

            public void AddCert(Uri uri, string body, params string[] links) => Responses[uri.AbsoluteUri] = () =>
            {
                var resp = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(body) };
                foreach (var link in links)
                {
                    Assert.True(resp.Headers.TryAddWithoutValidation("Link", link));
                }

                return resp;
            };

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
            {
                HttpResponseMessage Json(object value) => new HttpResponseMessage(HttpStatusCode.OK)
                {
                    Content = new StringContent(JsonConvert.SerializeObject(value, JsonUtil.CreateSettings()), System.Text.Encoding.UTF8, "application/json")
                };

                var uri = request.RequestUri.AbsoluteUri;
                AcceptHeaders[uri] = request.Headers.Accept.ToString();

                HttpResponseMessage resp;
                if (Responses.TryGetValue(uri, out var create))
                {
                    resp = create();
                }
                else if (uri == OrderLoc.AbsoluteUri)
                {
                    resp = Json(new Order { Status = OrderStatus.Valid, Certificate = CertLoc });
                }
                else if (request.Method == HttpMethod.Get)
                {
                    resp = Json(Helper.MockDirectoryV2);
                }
                else
                {
                    resp = new HttpResponseMessage(request.Method == HttpMethod.Head ? HttpStatusCode.OK : HttpStatusCode.NotFound) { Content = new StringContent("") };
                }

                resp.RequestMessage = request;
                resp.Headers.Add("Replay-Nonce", "nonce");
                return Task.FromResult(resp);
            }
        }

        private static IOrderContext CreateOrder(CertServer server)
        {
            var dirUri = new Uri("http://acme.d/directory");
            var http = new AcmeHttpClient(dirUri, new HttpClient(server));
            return new AcmeContext(dirUri, Helper.GetKeyV2(), http, accountUri: new Uri("http://acme.d/acct/1")).Order(OrderLoc);
        }

        [Fact]
        public async Task DownloadReportsPropertiesAndOptionalAlternates()
        {
            var server = new CertServer();
            server.AddCert(CertLoc, PropertiesPem + "\n" + DefaultPem,
                "<http://acme.d/directory>;rel=\"index\"", $"<{OptionalLoc}>;rel=\"acme-optional-alternate\"");

            var chain = await CreateOrder(server).Download();

            Assert.Equal(new[] { OptionalLoc }, chain.OptionalAlternates);
            Assert.Equal(PropertiesPem, chain.Properties);
            Assert.DoesNotContain("PROPERTIES", chain.Certificate.ToPem());
            Assert.DoesNotContain("PROPERTIES", chain.ToPem());
            Assert.Equal(new CertificateChain(DefaultPem).Certificate.ToDer(), chain.Certificate.ToDer());

            // the properties format is only requested for certificates
            Assert.StartsWith(WithProperties, server.AcceptHeaders[CertLoc.AbsoluteUri]);
            Assert.Equal("", server.AcceptHeaders[OrderLoc.AbsoluteUri]);

            // an optional alternate is not fetched as part of the order
            Assert.DoesNotContain(OptionalLoc.AbsoluteUri, server.AcceptHeaders.Keys);
        }

        [Fact]
        public async Task DownloadWithoutExtensions()
        {
            var server = new CertServer();
            server.AddCert(CertLoc, DefaultPem);

            // no link header at all, with a preferred chain which does not match
            var chain = await CreateOrder(server).Download("UnknownRoot");

            Assert.Null(chain.Properties);
            Assert.Empty(chain.OptionalAlternates);
            Assert.Equal(DefaultPem, chain.Certificate.ToPem());
        }

        [Fact]
        public async Task PreferredAlternateKeepsOptionalAlternates()
        {
            var unavailable = new Uri("http://acme.d/cert/1/missing");
            var alternate = new Uri("http://acme.d/cert/1/alt");

            var server = new CertServer();
            server.AddCert(CertLoc, DefaultPem,
                $"<{unavailable}>;rel=\"alternate\"", $"<{alternate}>;rel=\"alternate\"", $"<{OptionalLoc}>;rel=\"acme-optional-alternate\"");
            server.AddCert(alternate, AlternatePem, $"<{CertLoc}>;rel=\"alternate\"");

            var chain = await CreateOrder(server).Download("AlternateRoot");

            Assert.Equal(AlternatePem, chain.Certificate.ToPem());
            Assert.Equal(new[] { OptionalLoc }, chain.OptionalAlternates);
        }

        [Fact]
        public async Task FailedDownloadReportsAcmeError()
        {
            var ex = await Assert.ThrowsAsync<AcmeRequestException>(() => CreateOrder(new CertServer()).Download());

            Assert.Equal(HttpStatusCode.NotFound, ex.Error.Status);
        }

        [Fact]
        public async Task OptionalAlternateCanBePendingThenAvailable()
        {
            var server = new CertServer();
            server.Responses[OptionalLoc.AbsoluteUri] = () =>
            {
                var resp = new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new StringContent("") };
                resp.Headers.Add("Retry-After", "3600");
                return resp;
            };

            var order = CreateOrder(server);
            var pending = await order.DownloadOptionalAlternate(OptionalLoc);

            Assert.Null(pending.Chain);
            Assert.Equal(3600, pending.RetryAfter);
            Assert.StartsWith(WithProperties, server.AcceptHeaders[OptionalLoc.AbsoluteUri]);

            server.AddCert(OptionalLoc, PropertiesPem + "\n" + DefaultPem);
            var available = await order.DownloadOptionalAlternate(OptionalLoc);

            Assert.Equal(PropertiesPem, available.Chain.Properties);
            Assert.Equal(DefaultPem, available.Chain.Certificate.ToPem());
        }

        [Fact]
        public async Task UnavailableOptionalAlternateThrows()
        {
            await Assert.ThrowsAsync<AcmeRequestException>(() => CreateOrder(new CertServer()).DownloadOptionalAlternate(OptionalLoc));
        }

        [Theory]
        [InlineData("<http://acme.d/directory>;rel=\"index\", <http://acme.d/cert/1/landmark>;rel=\"acme-optional-alternate\"")]
        [InlineData("</cert/1/landmark>; title=\"a, b; c\"; rel=acme-optional-alternate")]
        [InlineData("<http://acme.d/cert/1/landmark>;rel=\"next acme-optional-alternate\"")]
        [InlineData("<http://acme.d/ignored>, <http://acme.d/cert/1/landmark>;REL=\"ACME-optional-alternate\"")]
        public async Task CanReadLinkHeaderForms(string link)
        {
            var server = new CertServer();
            server.AddCert(CertLoc, DefaultPem, link);

            Assert.Equal(new[] { OptionalLoc }, (await CreateOrder(server).Download()).OptionalAlternates);
        }

        [Fact]
        public async Task PastRetryAfterDateIsNotADelay()
        {
            var server = new CertServer();
            server.Responses[OptionalLoc.AbsoluteUri] = () =>
            {
                var resp = new HttpResponseMessage(HttpStatusCode.Accepted) { Content = new StringContent("") };
                resp.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(DateTimeOffset.UtcNow.AddHours(-1));
                return resp;
            };

            Assert.Equal(0, (await CreateOrder(server).DownloadOptionalAlternate(OptionalLoc)).RetryAfter);
        }

        [Theory]
        [InlineData(null)]
        [InlineData("")]
        [InlineData(PropertiesPem)]
        public void ChainRequiresACertificate(string pem)
        {
            Assert.Throws<AcmeException>(() => new CertificateChain(pem));
        }
    }
}
