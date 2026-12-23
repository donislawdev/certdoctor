# The semgrep that reads this tree in the semgrep job of ci.yml.
#
# Nothing builds this file. .github/scripts/semgrep_scan.sh reads the image on
# the FROM line and runs semgrep from it, and Dependabot moves the tag and the
# digest together.
#
# WHY AN IMAGE AND NOT A PACKAGE FROM PyPI, which is how it was installed until
# 2026-12-23. The package pins more than sixty others, and an advisory in any of
# them raised an alert against this repository: nine in the first month, seven
# of them waiting for semgrep's own next release and none about anything this
# project ships. An alert nobody here can act on teaches people to pass over the
# ones they can. Keeping those packages current is semgrep's work either way,
# and a new release still arrives as a pull request.
#
# The container is also given less. It sees the checkout read only and nothing
# else of the runner, where the package ran as the job itself. It runs as the
# job's own account and not as root, which is what this image starts as when
# nobody says otherwise.
#
# semgrep/semgrep is the image Semgrep publishes with each release
# (https://docs.semgrep.dev/semgrep-ci/packages-in-semgrep-docker, read
# 2026-12-23). semgrep is LGPL-2.1-or-later, read from the metadata of 1.189.0,
# and runs as a separate program over this tree. Measured on 2026-12-23 against
# the package of the same version, and as an ordinary account against root: the
# same files read and the same findings.
# The digest is the multi-platform index, read from Docker Hub that day.
FROM semgrep/semgrep:1.189.0@sha256:2408c330d17e5454690bb878ecbe48161ca20dca131c763128f0dc4b01e27d40
