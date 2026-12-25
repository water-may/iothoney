# Cowrie container image with a hardened entrypoint.
#
# The base image is distroless (no shell, no coreutils), so the entrypoint is
# a Python script that is executed with the interpreter from the Cowrie
# virtualenv.  It mints fresh SSH host keys on every start and then execs the
# twistd command that the base image declares as its CMD.
FROM cowrie/cowrie:latest

COPY --chown=999:999 entrypoint.py /cowrie/cowrie-git/entrypoint.py

WORKDIR /cowrie/cowrie-git

ENTRYPOINT ["/cowrie/cowrie-env/bin/python3", "/cowrie/cowrie-git/entrypoint.py"]
