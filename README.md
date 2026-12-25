# hybrid-envelope-encryption

**Datos en la nube, llave en casa.** Cifrado de sobre (*envelope encryption*) para nube híbrida: el
almacenamiento S3 solo guarda datos cifrados y la llave maestra nunca sale de tu OpenBao on-prem.

```mermaid
flowchart LR
  subgraph onprem["On-prem"]
    app["envelope.py<br/>cifra y descifra"]
    kek["OpenBao<br/>custodia la KEK"]
  end
  subgraph cloud["Nube"]
    s3["S3<br/>datos cifrados + DEK envuelta"]
  end
  app <-->|"DEK (TLS)"| kek
  app <-->|"solo cifrado"| s3
```

> **Repositorio de demostración.** Todo corre en local: SeaweedFS hace de nube y OpenBao arranca en
> modo dev, **con la KEK en memoria. Si reinicias el contenedor, pierdes la llave y los datos.**

## El problema

Con el cifrado en reposo habitual, el proveedor guarda los datos y también opera la llave. Protege
de un disco robado, pero no de quien controla la cuenta. Aquí se separan:

1. Cada fichero se cifra en local con su propia llave, la **DEK** (AES-256-GCM).
2. OpenBao envuelve esa DEK con la llave maestra, la **KEK**, que nunca se exporta.
3. A la nube suben solo el fichero cifrado y la DEK envuelta.

## Uso

Requiere Docker y Python 3.10 o superior.

```bash
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt

export BAO_ROOT_TOKEN=$(openssl rand -hex 16)
export AWS_ACCESS_KEY_ID=demo AWS_SECRET_ACCESS_KEY=$(openssl rand -hex 16)
docker compose up -d --wait
eval "$(./setup.sh clientes)"     # crea la KEK "clientes" y un token por rol

echo "dato confidencial" > factura.txt
BAO_TOKEN=$WRITER_TOKEN python envelope.py put factura.txt clientes/factura.txt
BAO_TOKEN=$READER_TOKEN python envelope.py get clientes/factura.txt recuperada.txt
```

El primer segmento del nombre (`clientes/`) es el dominio y elige la KEK. Para desmontar la demo:
`docker compose down -v`.

### Rotar la llave

```bash
bao() { docker compose exec -T -e BAO_TOKEN="$BAO_ROOT_TOKEN" openbao bao "$@"; }

bao write -f transit/keys/clientes/rotate
BAO_TOKEN=$ROTATOR_TOKEN python envelope.py rewrap clientes
bao write transit/keys/clientes/config min_decryption_version=2
```

Solo cambia la DEK envuelta: los datos ni se descargan ni se recifran. El último paso inutiliza las
DEK envueltas con la versión anterior. **Ejecútalo solo si `rewrap` terminó sin errores**: lo que
quede sin reenvolver, incluidas las copias de seguridad, deja de poder leerse.

### Borrado criptográfico

```bash
bao write transit/keys/clientes/config deletion_allowed=true
bao delete transit/keys/clientes      # irreversible
```

Sin KEK, todas las copias del dominio quedan ilegibles, también las que no controlas. Para que sea
definitivo hay que eliminar también las copias de seguridad de OpenBao que contengan la llave.

## Mínimo privilegio

| Rol | Única operación en OpenBao | Puede | No puede |
|---|---|---|---|
| `writer` | `datakey/plaintext` | Cifrar datos nuevos | Leer los existentes |
| `reader` | `decrypt` | Descifrar | Cifrar con esta herramienta |
| `rotator` | `rewrap` | Reenvolver las DEK | Ver datos o DEK en claro |

## Modelo de amenazas

| Situación | Resultado |
|---|---|
| Se filtra el bucket completo | Sin acceso a OpenBao no se descifra nada |
| Alguien altera un objeto | El descifrado falla |
| Alguien mueve o intercambia objetos | Falla: el cifrado está atado al bucket y al nombre |
| Se recupera una copia anterior a la rotación | Falla, si se subió `min_decryption_version` |

**Lo que NO cubre:**

- **Metadatos:** la nube ve nombres, tamaños y fechas.
- **Reversión:** quien controle el bucket puede reponer una versión antigua y válida del mismo
  objeto, o borrarlo.
- **DEK ya expuesta:** `rewrap` cambia el sobre, no la DEK. Si se filtró una DEK, hay que volver a
  cifrar el fichero.
- **Equipo cliente comprometido:** allí los datos y las DEK están en claro.
- **Disponibilidad:** si cae OpenBao no se descifra, y **si pierdes la KEK pierdes los datos**.

## Calidad

Cada fila del modelo de amenazas tiene su test, contra OpenBao y S3 reales, sin mocks de
servicios. Se ejecutan en CI.

```bash
python -m unittest -v
```

## Siguientes pasos en un proyecto real

OpenBao en alta disponibilidad con *auto-unseal*, TLS y copias probadas; AppRole u OIDC en lugar de
tokens creados a mano; credenciales de S3 distintas por rol; auditoría de OpenBao hacia el SIEM;
versionado del bucket y cifrado por bloques para ficheros de más de 256 MiB.

---

[LNix](https://lnix.es) · Licencia MIT
