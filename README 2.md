# security-policies-poc | Laboratorio de políticas centralizadas

Este repositorio simula un almacenamiento central de excepciones SCA y Container. **No es ROP ni reemplaza su decisión.** El microservicio descarga los archivos de solo lectura para comparar escaneos.

## Estructura

```
policies/microservicio-poc/sca/.snyk
policies/microservicio-poc/container/.snyk
.github/workflows/validate.yml
.github/CODEOWNERS.example
scripts/validate_policies.py
```

Ambas políticas empiezan vacías para obtener la primera línea base. Si el repositorio de aplicación tiene otro nombre, cambiar el directorio correspondiente. Para otro microservicio, crear su propia carpeta con los dos archivos.

## Crear una excepción para probar

Después de ejecutar el primer workflow del microservicio, copiar el ID real del producto correcto y editar su `.snyk`:

```yaml
version: v1.25.0
ignore:
  'SNYK-JAVA-REEMPLAZAR-POR-ID-REAL':
    - '*':
        reason: 'LAB-001 | Solo prueba, no es waiver ROP'
        expires: '2026-12-30T00:00:00.000Z'
patch: {}
```

Actualizar la fecha a una futura en UTC (con milisegundos, entre comillas). Para la prueba de vencimiento usar una fecha pasada. El patrón `'*'` aplica a todas las ocurrencias del ID en ese proyecto; en producción se debe evaluar un alcance más estrecho. No copiar el ID ficticio. Para eliminar excepciones, volver a `ignore: {}`. No generar excepciones de producción desde este laboratorio.

## Workflow y permisos

`Validate central policies` corre en PR/push a `main` y manualmente; verifica versión, estructura, motivo y fecha. Permite excepciones vencidas con advertencia para probar la expiración del CLI. No valida un ticket real ni comprueba aprobación ROP. No usa secretos.

Para probar control mediante revisión: renombrar `.github/CODEOWNERS.example` a `.github/CODEOWNERS`, sustituir `@ORG/security-team` por un equipo real con permisos de escritura; hacer merge inicial con un administrador autorizado. Activar un ruleset para `main`: PR obligatorio, revisión de propietarios, descartar aprobaciones obsoletas y exigir `validate-policies`, sin bypass no autorizados. Otorgar a Desarrollo únicamente lectura si corresponde; la identidad del pipeline solo requiere lectura. CODEOWNERS no impide editar en ramas y no es control suficiente para un gate de producción.

## Consumo

En el microservicio, configurar `POLICY_REPO` (si difiere del default), `POLICY_REF` (main o SHA) y `POLICY_REPO_TOKEN` con lectura del repositorio privado. El workflow registra el commit central y hashes SHA256 de políticas en el artifact. Este repositorio no contiene tokens ni ejecuta escaneos. Para una implementación corporativa, exigir la autorización ROP y evitar whitelists independientes que oculten hallazgos.
