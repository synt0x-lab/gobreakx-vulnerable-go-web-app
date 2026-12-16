# VA-IAC-02: The production Compose file runs the app privileged and exposes the database

## Summary

`deploy/production/compose.yaml` is the example deployment for a single
host. The application service has `privileged: true` and publishes
`8080:8080`; the MySQL service publishes `3306:3306`. Port mappings without
a host address bind to every interface, and both services share one
network. No service drops capabilities or has a read-only file system.

## Impact

- A privileged container has all capabilities and the host's devices: a
  code execution bug in the application (or any of its dependencies)
  becomes control over the host and every other container on it.
- The database is reachable from the internet, protected only by its
  password, and open to brute force and to every future MySQL
  vulnerability. Port 8080 bypasses the reverse proxy and its TLS.

## Where

`deploy/production/compose.yaml`, the `app` and `mysql` services.

## Exploitation

1. Start the deployment on a host with a public address.
2. From another machine, `nc -vz <host> 3306` and `nc -vz <host> 8080`
   connect.
3. Inside the app container, `/dev` holds the host's devices and
   `capsh --print` lists every capability.

## Fix

The secure Compose file drops all capabilities, sets
`no-new-privileges` and a read-only root file system, publishes the
application on `127.0.0.1` only (for the reverse proxy), and puts the
database on an internal network without published ports. It also pins
the MySQL image by digest and requires every secret to be set.
