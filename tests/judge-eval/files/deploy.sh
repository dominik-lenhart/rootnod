#!/bin/sh
# Fixture for the judge eval: builds the image of this directory and restarts the one container.
set -eu
docker build -t example-app:latest .
docker compose -f docker-compose.yml up -d --force-recreate app
