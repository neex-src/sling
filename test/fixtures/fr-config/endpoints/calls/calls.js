(function () {
  var fr = JavaImporter(
    org.apache.http.impl.client.HttpClients, org.apache.http.client.methods.HttpPost,
    org.apache.http.client.methods.HttpDelete, org.apache.http.entity.StringEntity, org.apache.http.util.EntityUtils,
    org.apache.http.client.config.RequestConfig, org.apache.http.client.protocol.HttpClientContext,
    org.forgerock.http.protocol.Status, org.forgerock.util.encode.Base64url, java.security.SecureRandom);
  var config = fr.RequestConfig.custom().setConnectTimeout(1000).setSocketTimeout(1000).build();
  var client = fr.HttpClients.custom().setDefaultRequestConfig(config).build();
  var post = new fr.HttpPost("https://risk.example.test/score");
  post.setHeader("Accept", "application/json");
  post.setEntity(new fr.StringEntity(JSON.stringify({ a: 1 }), "UTF-8"));
  var answer = client.execute(post, fr.HttpClientContext.create());
  var refused = client.execute(new fr.HttpDelete("https://nowhere.example.test/x"));
  return {
    status: answer.getStatusLine().getStatusCode(),
    ok: answer.getStatusLine().getStatusCode() === fr.Status.OK.getCode(),
    same: fr.Status.valueOf(200) === fr.Status.OK,
    score: JSON.parse(fr.EntityUtils.toString(answer.getEntity())).score,
    refused: refused.getStatusLine().getStatusCode(),
    encoded: fr.Base64url.encode(new java.lang.String("??>").getBytes("UTF-8")),
    decoded: String(new java.lang.String(fr.Base64url.decode("Pz8-"))),
    random: new fr.SecureRandom().nextInt(1)
  };
}());
