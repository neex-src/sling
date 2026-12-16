var user = nodeState.get("username");

// the tenant itself: a managed object, then a custom endpoint
var mail = openidm.query("managed/alpha_user", { _queryFilter: "userName eq '" + user + "'" }).result[0].mail;
var profile = openidm.read("endpoint/profile/" + user);

// an outside service
var risk = httpClient.send(systemEnv.getProperty("esv.risk.url") + "/score?key=" + systemEnv.getProperty("esv.orders.key"),
                           { method: "GET" }).get();

// the tenant over its own URL, as any client calls it: a token, then the endpoint
var base = systemEnv.getProperty("esv.tenant.url");
var token = httpClient.send(base + "/am/oauth2/realms/root/realms/alpha/access_token", {
  method: "POST",
  headers: { "Content-Type": "application/x-www-form-urlencoded" },
  body: "grant_type=client_credentials&client_id=orders-service&client_secret=orders-secret"
}).get();
var own = httpClient.send(base + "/openidm/endpoint/profile/" + user,
                          { method: "GET", headers: { Authorization: "Bearer " + token.json().access_token } }).get();

logger.info("checks for " + user + ": risk " + risk.json().score);
action.goTo(risk.json().score < 50 ? "true" : "false")
  .putSessionProperty("mail", mail)
  .putSessionProperty("inside", profile.mail)
  .putSessionProperty("own", own.json().userName);
