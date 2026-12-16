(function () {
  accessToken.setField("client", accessToken.getClientId() + "/" + accessToken.getGrantType());
  if (identity) {
    var mail = identity.getAttribute("mail");
    if (!mail.isEmpty()) accessToken.setField("mail", mail.iterator().next());
  }
  if (scopes.contains("fr:idm:*")) accessToken.addExtraData("note", "idm");
}());
