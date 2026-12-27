# shellcheck shell=sh
# Installed as /etc/profile.d/hermes-path.sh. Login shells get the image's umask, and the
# s6 tools that /etc/profile's PATH reset drops; hermes.sh (docker/profile-hermes-path.sh)
# then puts the hermes folders first.
umask 002
case ":$PATH:" in
  *:/command:*) ;;
  *) PATH="/command:$PATH" ;;
esac
export PATH
