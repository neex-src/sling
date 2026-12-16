(function () {
  var hit = openidm.query("managed/alpha_user", { _queryFilter: "userName eq '" + request.resourcePath + "'" }).result;
  if (!hit.length) { throw { code: 404, message: "no user " + request.resourcePath }; }
  logger.info("profile of " + request.resourcePath);
  return { userName: hit[0].userName, mail: hit[0].mail, component: context.security.authorization.component };
}());
