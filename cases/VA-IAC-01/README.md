# VA-IAC-01: The production image runs as root from moving tags and bakes in the key

## Summary

`deploy/production/Dockerfile` builds the image that the example
production deployment runs. It starts from `node:latest` and
`golang:latest`, uses the full Go image as the runtime, has no `USER`
instruction, and turns the build argument `GBX_KEY` into an environment
variable of the image.

## Impact

- The server runs as root inside a container that has a shell, a compiler
  and package managers: any code execution bug gets a full toolbox and the
  highest privileges the container allows.
- `latest` changes under the build: two builds of the same commit can
  differ, and a compromised or broken upstream release enters production
  unnoticed.
- The application key is part of the image configuration. Everyone who
  can pull the image (a registry, a CI cache, a colleague's laptop) reads
  it with `docker history` or `docker inspect`. The key signs the entry
  codes on the tickets and the preview links of draft events: with it,
  anyone makes a valid entry code for any ticket and opens the public page
  of any unpublished event. (API tokens are signed with another key, the
  one in the source code: VA-SECRET-01.)

## Where

`deploy/production/Dockerfile`: the base images with moving `latest`
tags, the runtime stage and its `ARG` and `ENV` instructions, and the
file as a whole, which has no `USER` instruction, so `CMD` starts the
server as root. Scanners report the missing instruction on the first
line of the file or on `CMD`.

## Exploitation

1. Build the image as the deployment does, with `--build-arg GBX_KEY=...`.
2. `docker image inspect` shows `GBX_KEY` in `Config.Env`, and running
   `id` in a container of the image shows `uid=0(root)`.

## Fix

The secure Dockerfile pins every base image by digest, builds in a
separate stage, runs the static binary on `distroless/static:nonroot` as
user 65532, and takes keys only from the environment at run time. Images
must not contain secrets; runtime images should contain only what the
program needs, running as an unprivileged user.
