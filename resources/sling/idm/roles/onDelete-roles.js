// The onDelete hook of managed roles, a file that ships inside Ping: a granted role stays.
// Ping loads the role's members; here a grant is kept on the user, so the users are searched too.
(function () {
  var ref = resourceName + "/" + object._id;
  var granted = (object.members && object.members.length > 0) ||
    openidm.query(resourceName.replace(/role$/, "user"), { _queryFilter: "true" }).result.some(function (u) {
      return (u.roles || []).some(function (r) { return r._ref === ref; });
    });
  if (granted) throw { code: 409, message: "Cannot delete a role that is currently granted" };
}());
