(function () {
  var fr = JavaImporter(java.util.ArrayList, org.forgerock.util.encode.Base64);
  openidm.create("repo/link", null, { linkType: "kept", firstId: "a", secondId: "b" });
  var found = openidm.query("repo/link", { _queryFilter: "/firstId eq 'a'" }).result;
  var seen = new fr.ArrayList();
  found.forEach(function (l) { seen.add(l.secondId); });
  openidm["delete"]("repo/link/" + found[0]._id, null);
  return { linked: seen.get(0), left: openidm.query("repo/link", { _queryFilter: "true" }).resultCount,
           on: java.lang.Boolean.TRUE, theme: openidm.read("config/ui/themerealm") !== null,
           encoded: fr.Base64.encode(new java.lang.String("abc").getBytes("UTF-8")) };
}());
