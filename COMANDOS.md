# H4CK-OS — Guía de Comandos

> Todos los comandos se ejecutan desde `c:\Users\MattLpzZ\Downloads\REPOSITORIOS\H4CK-OS\`

---

## Arrancar la plataforma

```powershell
docker compose up -d
```

Primera vez tarda ~2-5 min (compila React + descarga imágenes).  
Después es rápido. Abre `http://localhost:7860` cuando termine.

---

## Parar todo

```powershell
docker compose down
```

---

## Ver logs en vivo

```powershell
# Todo
docker compose logs -f

# Solo el backend
docker compose logs -f core

# Solo el build de React
docker compose logs -f frontend-build
```

---

## Actualizar el backend (Python)

Los cambios en `core/server.py` se aplican automáticamente (hot-reload).  
No necesitas hacer nada — guarda el archivo y el servidor recarga solo.

---

## Actualizar el frontend (React)

Cuando cambias archivos en `netscope/src/`:

```powershell
docker compose up -d --force-recreate frontend-build
docker compose restart core
```

Esto recompila React y reinicia el backend para que sirva los nuevos archivos.

---

## Rebuild completo (desde cero)

Úsalo si cambias dependencias (`requirements.txt` o `package.json`):

```powershell
docker compose down
docker compose up -d --build
```

---

## Ver estado de los contenedores

```powershell
docker compose ps
```

---

## Entrar al contenedor del backend

```powershell
docker exec -it h4ck-os-core bash
```

---

## Reindexar el Vault manualmente

```powershell
curl -X POST http://localhost:7860/api/vault/reindex
```

---

## Accesos

| Servicio | URL |
|----------|-----|
| H4CK-OS (frontend + API) | http://localhost:7860 |
| API docs (Swagger) | http://localhost:7860/docs |
| Reverse shell listener 1 | puerto 4444 |
| Reverse shell listener 2 | puerto 4445 |
| Reverse shell listener 3 | puerto 4446 |

---

## Puertos internos Docker

| Contenedor | Puerto | Para qué |
|------------|--------|----------|
| `h4ck-os-core` | 7860 | FastAPI + React |
| `h4ck-os-msf` | 55553 | Metasploit RPC |
| `h4ck-os-frontend-build` | — | Solo compila, no expone puerto |

---

## Solución de problemas

**La página no carga después de arrancar:**
```powershell
docker compose logs frontend-build
```
Si dice `error` en el build de React, revisa que `netscope/src/` no tenga errores de sintaxis.

**El backend no arranca:**
```powershell
docker compose logs core --tail=30
```

**Forzar reconstrucción de la imagen de Python (si cambiaste el Dockerfile):**
```powershell
docker compose build core --no-cache
docker compose up -d
```

**Limpiar todo y empezar desde cero:**
```powershell
docker compose down -v
docker compose up -d --build
```
> `-v` elimina los volúmenes (incluyendo ChromaDB y el dist de React).
