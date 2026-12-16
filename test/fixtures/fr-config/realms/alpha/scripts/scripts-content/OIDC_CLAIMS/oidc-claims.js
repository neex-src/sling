(function () {
  var fr = JavaImporter(org.forgerock.oauth2.core.UserInfoClaims,
                        org.forgerock.oauth2.core.exceptions.InvalidRequestException);
  if (requestProperties.get("requestParams").get("fail")) throw new fr.InvalidRequestException("asked to fail");
  var computed = {};
  if (scopes.contains("openid")) {
    var mail = identity.getAttribute("mail");
    computed.sub = claims.get("sub");
    computed.contact = mail.isEmpty() ? "none" : mail.toArray()[0];
  }
  return new fr.UserInfoClaims(computed, {});
}());
