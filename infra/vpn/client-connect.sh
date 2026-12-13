#!/bin/sh
# client-connect do OpenVPN: o certificado do dispositivo tem de pertencer ao utilizador
# autenticado por PAM. Convenção: CN = <utilizador>-<dispositivo> (ex.: aluno-portatil).
case "${common_name:-}" in
  "${username:-?}"-*) exit 0 ;;
esac
echo "client-connect: o certificado ${common_name:-?} não pertence a ${username:-?}" >&2
exit 1
