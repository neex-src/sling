// Ships inside Ping. IDM 7.3 defaults only the account status.
exports.setDefaultFields = function (object) {
  if (!object.accountStatus) object.accountStatus = "active";
};
