# CogniFlow release publisher

This public project verifies the transition from cf-service-client 0.1.18 to 0.1.19
using a short-lived test authority. It does not publish to PyPI or enroll a production key.
Only the official Hub and its verified installer determine production permissions.

The two separate GitHub Actions projects check the published wheel, its provenance,
the public Hub catalog and the two installation profiles. Test release evidence is on
the signed-v1 data branch. The admission workflow compares the two published resolvers
for Standard and Offset-Exchange. The live Workbench check covers the current 0.1.18
installation. Availability of a compatible installer and corresponding grants on
the proposed basis remains an independent activation requirement.

This time-limited test reuses a pinned validation digest from the Jena and dependency
checks. An actual production evaluation must repeat those checks in the trusted
validation environment. Scheduled test runs are stopped after the experiment.
