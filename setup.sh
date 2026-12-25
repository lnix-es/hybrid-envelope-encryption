#!/usr/bin/env bash
# Crea el bucket, la KEK de un dominio y un token de mínimo privilegio por rol.
# Uso: eval "$(./setup.sh clientes)"
set -euo pipefail
cd "$(dirname "$0")"

domain=${1:?uso: ./setup.sh <dominio>}
[[ $domain =~ ^[a-z0-9][a-z0-9-]*$ ]] || { echo "dominio no válido: $domain" >&2; exit 1; }

# Crea el bucket por la API S3. 409 = ya existía: el script se puede repetir.
status=$(docker compose exec -T s3 sh -c '
  curl -s -o /dev/null -w "%{http_code}" -X PUT --aws-sigv4 aws:amz:us-east-1:s3 \
    --user "$AWS_ACCESS_KEY_ID:$AWS_SECRET_ACCESS_KEY" "http://127.0.0.1:8333/$1"
' setup "${BUCKET:-boveda}" </dev/null)
[[ $status == 200 || $status == 409 ]] || { echo "no se pudo crear el bucket: HTTP $status" >&2; exit 1; }

docker compose exec -T -e BAO_TOKEN="$BAO_ROOT_TOKEN" openbao sh -euc '
  domain=$1
  bao secrets list | grep -q "^transit/" || bao secrets enable transit >&2
  bao write -f "transit/keys/$domain" >/dev/null

  role() { # variable, rol, operación de transit: una sola capacidad por rol
    printf "path \"transit/%s/%s\" { capabilities = [\"update\"] }\n" "$3" "$domain" |
      bao policy write "$domain-$2" - >&2
    token=$(bao token create -policy="$domain-$2" -no-default-policy -orphan -ttl=1h -field=token)
    echo "export $1=$token"
  }
  role WRITER_TOKEN writer datakey/plaintext
  role READER_TOKEN reader decrypt
  role ROTATOR_TOKEN rotator rewrap
' setup "$domain" </dev/null
