// Ships inside Ping, where it schedules a job per temporal constraint of the role. There is no
// scheduler here, so a role with constraints is named in the log.
exports.manageTemporalConstraints = function () {
  var role = globalThis.object || globalThis.oldObject;
  if (role && role.temporalConstraints) logger.warn("sling does not run temporal constraints: {}", role._id);
};
