# The golangci-lint that reads this tree in the checks job of ci.yml.
#
# Nothing builds this file and no job runs this image. ci.yml takes the version
# from the tag and compiles that golangci-lint from its module, because a linter
# built with an older Go than go.mod names refuses the tree, and the published
# image is built with whatever Go was newest on its day. The version lives here
# because this is a form Dependabot can move. A module of ours that required it
# would carry some two hundred others, each a source of alerts about a tool that
# never reaches a user.
#
# golangci/golangci-lint is the image the project publishes with each release
# (https://golangci-lint.run/docs/welcome/install/local/, read 2026-12-29). The
# digest is the multi-platform index, read from Docker Hub that day.
# GPL-3.0, read at https://github.com/golangci/golangci-lint/blob/v2.16.0/LICENSE
# on 2026-12-29. It runs as a separate program over this tree.
FROM golangci/golangci-lint:v2.16.0@sha256:8e228091f8898f4c47250baee41ec2a45efe3a4e8d34872a3d041b05ce86ff93
