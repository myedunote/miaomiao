#!/bin/sh
set -e

# Get PUID and PGID from environment variables (default to 1000)
PUID=${PUID:-1000}
PGID=${PGID:-1000}

echo "Starting with UID: $PUID, GID: $PGID"

# Update user and group IDs if they differ from default
if [ "$PUID" != "1000" ] || [ "$PGID" != "1000" ]; then
    echo "Updating appuser UID to $PUID and GID to $PGID"

    # Remove existing user/group
    userdel appuser 2>/dev/null || true
    groupdel appuser 2>/dev/null || true

    # Create new user/group with specified IDs
    groupadd -g "$PGID" appuser
    useradd -u "$PUID" -g appuser -m appuser
fi

# Create and fix permissions for mounted data directories
mkdir -p /app/data /app/subscribes /app/rule_templates

echo "Fixing permissions for mounted volumes..."
chown -R appuser:appuser /app/data /app/subscribes /app/rule_templates

# A previous in-app update can leave a different server and embedded UI in the volume.
UPDATED_SERVER="/app/data/server"
ORIGINAL_SERVER="/app/server"

SERVER_BINARY="$ORIGINAL_SERVER"
if [ "${MMW_USE_DATA_SERVER:-0}" = "1" ]; then
    if [ -f "$UPDATED_SERVER" ] && [ -x "$UPDATED_SERVER" ]; then
        SERVER_BINARY="$UPDATED_SERVER"
    fi
else
    export MMW_IMAGE_MANAGED=1
    if [ -f "$UPDATED_SERVER" ]; then
        echo "Ignoring persisted server binary at $UPDATED_SERVER (image-managed deployment)"
    fi
fi

# Set DOCKER environment variable for in-app update detection
export DOCKER=1

# Use gosu to drop privileges and run the application as appuser
echo "Starting server binary $SERVER_BINARY as appuser..."
exec gosu appuser "$SERVER_BINARY"
