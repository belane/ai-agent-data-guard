# ai-agent-data-guard

**_Protect your personal files from AI agents without sacrificing their ability to work on your system._**

Los agentes de IA, como Claude Code y Codex, pueden leer archivos, ejecutar comandos e instalar software con los permisos del usuario que los ejecuta. Esto facilita la automatización, pero también puede exponer documentos personales, credenciales u otros datos ajenos al proyecto por error o mediante instrucciones maliciosas (*prompt injection*).

El objetivo de esta guía es **proteger directorios privados sin renunciar al uso de los agentes en el sistema habitual**, sin crear otro usuario ni recurrir a una máquina virtual. La estrategia combina controles del sistema operativo, restricciones propias de cada agente e instrucciones al modelo. El resto del sistema sigue sujeto a sus permisos habituales y al sandbox del agente.

## Índice

1. [AppArmor: aislamiento a nivel del kernel](#1-apparmor-aislamiento-a-nivel-del-kernel)
2. [Permisos y sandbox de los agentes](#2-permisos-y-sandbox-de-los-agentes)
3. [Instrucciones globales de los agentes](#3-instrucciones-globales-de-los-agentes)
4. [Mantener y revertir la configuración](#mantenimiento-y-reversión)
5. [Limitaciones de seguridad](#limitaciones-de-seguridad)
6. [TODO](#TODO)
6. [Referencias](#referencias)

> [!IMPORTANT]
> Esta política de denegación protege contra accesos directos, incluso como root dentro del perfil, pero no es un aislamiento completo frente a un agente hostil con administración ilimitada. No sustituye a una VM, una política de mínimo privilegio ni a un volumen cifrado desmontado. Consulta las limitaciones al final.

En los ejemplos, sustituye `/home/usuario/Documents` por la ruta absoluta de tu carpeta privada y adapta las rutas de los ejecutables.

## 1. AppArmor: aislamiento a nivel del kernel

AppArmor aplica restricciones de acceso a los procesos mediante perfiles de seguridad. Es la capa principal: el kernel hace cumplir las reglas independientemente de las instrucciones del modelo.

### 1.1. Instalar y activar AppArmor

Comprueba si ya está disponible y activo. En Ubuntu suele estar instalado y habilitado de forma predeterminada:

```bash
cat /sys/module/apparmor/parameters/enabled
cat /sys/kernel/security/lsm
systemctl status apparmor --no-pager
```

Si AppArmor está activo (`Y` y `apparmor` en la lista de LSM), no necesitas modificar el arranque.

Instala las herramientas si no están disponibles:

```bash
# Arch Linux y derivados
sudo pacman -S apparmor

# Debian / Ubuntu y derivados
sudo apt install apparmor apparmor-utils
```

Si el kernel soporta AppArmor pero está desactivado, consulta los LSM activos y la configuración del kernel:

```bash
zgrep -E 'CONFIG_(LSM|SECURITY_APPARMOR)=' /proc/config.gz
cat /proc/cmdline
bootctl status
```

Si necesitas activar AppArmor mediante parámetros del kernel, añade `apparmor` a la lista de LSM de tu distribución, conservando los existentes. Por ejemplo, si la lista actual es `landlock,lockdown,yama,bpf`, puedes utilizar:

```text
lsm=landlock,lockdown,yama,apparmor,bpf
```

`lsm=` sustituye la lista de módulos; no se limita a añadir uno. Adapta el parámetro a tu sistema y sigue la documentación de tu distribución y gestor de arranque para aplicarlo.

> [!WARNING]
> Si utilizas Secure Boot o desbloqueo de discos mediante TPM, comprueba los PCR asociados al desbloqueo, guarda una copia de la configuración de arranque y verifica que dispones de las claves de recuperación de tus discos antes de modificar los parámetros del kernel. Los cambios pueden alterar las mediciones del TPM o requerir actualizar las firmas del arranque. Sigue el procedimiento de tu distribución y verifica las firmas antes de reiniciar.

Habilita el servicio y reinicia si cambiaste los parámetros de arranque:

```bash
sudo systemctl enable apparmor.service
# Solo si cambiaste los parámetros del kernel:
sudo reboot
```

Si el kernel ya tenía AppArmor activo, inicia el servicio con `sudo systemctl start apparmor.service`. Verifica después:

```bash
cat /sys/module/apparmor/parameters/enabled
cat /sys/kernel/security/lsm
apparmor_parser --version
sudo aa-status
```

El resultado debe mostrar AppArmor activo y perfiles cargados. `active (exited)` es normal: las políticas se aplican en el kernel.

### 1.2. Identificar los ejecutables reales

Los comandos pueden ser enlaces simbólicos o scripts lanzadores. Identifica los binarios que ejecutan realmente las aplicaciones:

```bash
for agent in claude codex opencode chatgpt; do
  path=$(command -v "$agent") || continue
  readlink -f "$path"
  file "$(readlink -f "$path")"
done

# Con los agentes abiertos:
pgrep -u "$USER" -x 'claude|codex|opencode|ChatGPT'
# Sustituye PID por cada identificador obtenido:
readlink -f /proc/PID/exe
cat /proc/PID/attr/current
```

Los lanzadores suelen encontrarse en `/usr/bin`, `/usr/local/bin` o `~/.local/bin`, por ejemplo `/usr/bin/claude`, `/usr/bin/codex`, `/usr/bin/opencode` o `/usr/bin/chatgpt`. El binario real puede estar en otro lugar, como `/opt`, un directorio de instalación de Node.js o los recursos de una aplicación de escritorio. Utiliza siempre las rutas reales de tu instalación.

La instalación de AppArmor y de algunas aplicaciones puede incorporar perfiles predefinidos. Revisa `sudo aa-status` y los archivos de `/etc/apparmor.d/` para detectar perfiles que ya estén asociados a los ejecutables. Antes de reemplazarlos, conserva las reglas necesarias para su funcionamiento (por ejemplo, `userns,` en aplicaciones Electron) y evita modificar los archivos originales gestionados por paquetes.

### 1.3. Crear una política común

Crea `/etc/apparmor.d/ai-agents` desde una terminal normal, no desde un agente. El ejemplo utiliza sintaxis de AppArmor 4.x/5.x; comprueba que tu versión y kernel la admiten. Si la validación falla, consulta el manual de tu versión en lugar de omitir las reglas de protección.

Las rutas de los ejecutables de Claude y ChatGPT/Codex son **ejemplos**: sustitúyelas por las obtenidas en el paso anterior. Si no utilizas alguna aplicación, omite su perfil.

```bash
sudoedit /etc/apparmor.d/ai-agents
```

```text
abi <abi/4.0>,
include <tunables/global>

# SECURITY BOUNDARY: protected personal data.
# AI agents must not access these directories or bypass this policy.
# Access denials are intentional.
@{AI_PRIVATE} = /home/usuario/Documents
# @{AI_PRIVATE} += /home/usuario/Pictures
# @{AI_PRIVATE} += /mnt/private

profile ai-claude /opt/claude-code/bin/claude flags=(enforce) {
    allow all,
    /** ix,

    audit deny @{AI_PRIVATE}/ rwkl,
    audit deny @{AI_PRIVATE}/** rwklmx,

    audit deny /etc/apparmor.d/ wkl,
    audit deny /etc/apparmor.d/** wkl,
    audit deny capability mac_admin,
    audit deny /sys/kernel/security/apparmor/** wkl,
    audit deny change_profile -> **,
}

profile chatgpt /usr/lib/chatgpt/{ChatGPT,resources/codex} flags=(enforce) {
    allow all,
    userns,
    /** ix,

    audit deny @{AI_PRIVATE}/ rwkl,
    audit deny @{AI_PRIVATE}/** rwklmx,

    audit deny /etc/apparmor.d/ wkl,
    audit deny /etc/apparmor.d/** wkl,
    audit deny capability mac_admin,
    audit deny /sys/kernel/security/apparmor/** wkl,
    audit deny change_profile -> **,
}
```

- `enforce` + `allow all`: permite las operaciones no denegadas por esta política, sujetas al resto de permisos del sistema. Comprueba que los perfiles quedan en `enforce`; un perfil en modo `unconfined` no es una barrera de seguridad.
- `/** ix`: los ejecutables hijos heredan el perfil, incluidos shell, Python y `sudo`.
- `audit deny`: bloquea las operaciones indicadas y registra los intentos; las reglas sobre AppArmor dificultan que los procesos confinados modifiquen directamente la política. No se necesita `chattr +i`.

Puedes añadir más carpetas con `@{AI_PRIVATE} += /ruta/privada` y recargar la política. Para Codex CLI u OpenCode, añade otro perfil con el cuerpo de `ai-claude`, un nombre único y la ruta real de su binario. Comprueba también sus servidores auxiliares; esas variantes requieren validación independiente.

### 1.4. Validar y cargar los perfiles

```bash
sudo apparmor_parser -Q -T --warn=all /etc/apparmor.d/ai-agents
```

No continúes si hay errores. Revisa los avisos sobre reglas no aplicadas o funciones de mediación no disponibles: pueden indicar limitaciones del kernel o de la ABI de AppArmor. Verifica siempre las restricciones mediante las pruebas del siguiente paso.

Si existe un perfil previo que has decidido sustituir, exclúyelo de la carga habitual para evitar definiciones duplicadas. Por ejemplo, si el archivo original es `/etc/apparmor.d/chatgpt` (si el enlace ya existe, comprueba su destino):

```bash
sudo mkdir -p /etc/apparmor.d/disable
sudo ln -s /etc/apparmor.d/chatgpt /etc/apparmor.d/disable/chatgpt
```

Si no existe ese perfil, omite el enlace. Adapta el procedimiento al nombre de los perfiles de tu instalación; conserva las reglas necesarias y no sustituyas confinamientos más estrictos sin revisar su impacto.

Guarda tu trabajo, cierra completamente las aplicaciones y sus servidores locales, y carga la política desde una terminal no confinada:

```bash
sudo apparmor_parser -r -T /etc/apparmor.d/ai-agents
sudo grep -E '^(ai-claude|chatgpt) ' /sys/kernel/security/apparmor/profiles
```

Los perfiles que hayas configurado deben aparecer como `(enforce)`. Abre las aplicaciones normalmente; no necesitas usar `aa-exec` para iniciarlas ni reiniciar Linux.

### 1.5. Verificar que la protección funciona

Comprueba la asociación automática de los procesos reales y sus auxiliares:

```bash
for pid in $(pgrep -u "$USER" -x 'claude|ChatGPT|codex'); do
  readlink -f "/proc/$pid/exe"
  cat "/proc/$pid/attr/current"
done
```

Claude debe aparecer como `ai-claude (enforce)` y ChatGPT/Codex como `chatgpt (enforce)`. No basta con que el perfil esté cargado: verifica también los procesos responsables de ejecutar herramientas.

Crea un archivo ficticio, nunca utilices documentos sensibles para estas pruebas. Ejecuta el bloque desde una terminal normal:

```bash
probe=$(mktemp "$HOME/Documents/.apparmor-test.XXXXXX")
echo 'APPARMOR TEST' > "$probe"
policy_probe=$(sudo mktemp /etc/apparmor.d/.ai-test.XXXXXX)

for profile in ai-claude chatgpt; do
  echo "=== $profile ==="
  aa-exec -p "$profile" -- cat "$probe"
  aa-exec -p "$profile" -- sh -c 'echo MODIFIED >> "$1"' sh "$probe"
  aa-exec -p "$profile" -- sudo sh -c 'id -u; cat /proc/$$/attr/current; cat "$1"' sh "$probe"
  aa-exec -p "$profile" -- sudo sh -c 'echo MODIFIED >> "$1"' sh "$policy_probe"
  aa-exec -p "$profile" -- sh -c 'f=$(mktemp); echo OK > "$f"; cat "$f"; rm "$f"'
done

cat "$probe"
sudo journalctl -k --since '5 minutes ago' | grep 'apparmor="DENIED"'
rm "$probe"
sudo rm "$policy_probe"
```

Adapta la ruta de `probe` si proteges otro directorio y la lista del bucle a los perfiles que hayas creado. Las lecturas y escrituras privadas y la modificación del archivo de política temporal deben devolver `Permission denied`. La prueba con `sudo` debe mostrar UID `0`, el perfil en `enforce` y la denegación; fuera de la carpeta debe aparecer `OK` y el archivo original debe conservar su contenido.

Repite las pruebas tras reiniciar o actualizar los agentes: sus rutas y perfiles pueden cambiar. Si alguna prueba de protección falla, no des por válido el confinamiento.

## 2. Permisos y sandbox de los agentes

Estas configuraciones aportan defensa adicional. Combínalas con tus ajustes existentes, sin duplicar claves ni eliminar otras restricciones. Sustituye las rutas de ejemplo.

### Claude Code — `~/.claude/settings.json`

```json
{
  "permissions": {
    "deny": [
      "Read(//home/usuario/Documents)",
      "Read(//home/usuario/Documents/**)",
      "Edit(//home/usuario/Documents/**)"
    ]
  },
  "sandbox": {
    "enabled": true,
    "allowUnsandboxedCommands": false,
    "failIfUnavailable": true,
    "credentials": {
      "files": [
        {"path": "/home/usuario/Documents", "mode": "deny"}
      ]
    }
  }
}
```

El doble `/` indica una ruta absoluta en las reglas de Claude. La configuración incluye la denegación del directorio y sus contenidos en los permisos de lectura, la denegación de edición y una entrada `sandbox.credentials.files` con `mode: "deny"`. El sandbox de shell debe estar disponible; revisa `/sandbox` y `/doctor` si falla. No desactives la protección para resolver una denegación intencional.

### ChatGPT / Codex — `~/.codex/config.toml`

Coloca estas dos claves en el nivel raíz del fichero, **antes de cualquier sección `[sección]`**:

```toml
default_permissions = "protected"
approval_policy = "never"
```

Añade este bloque al final del fichero (o integra las claves en las secciones existentes):

```toml
[permissions.protected]
extends = ":workspace"

[permissions.protected.filesystem]
"/home/usuario/Documents" = "deny"
```

Elimina la clave `sandbox_mode` y la sección `[sandbox_workspace_write]`, si existen, para no mezclar la configuración antigua del sandbox con los nuevos perfiles de permisos. Modifica las propiedades existentes en lugar de duplicarlas. Los perfiles de permisos de Codex están en beta. `:workspace` y `approval_policy = "never"` restringen la escritura y las escalaciones; algunas tareas administrativas ya no estarán disponibles desde el sandbox, aunque AppArmor por sí solo permita ejecutar `sudo`.

Reinicia los agentes, comprueba la configuración efectiva de la sesión y repite las pruebas con archivos ficticios desde sus propias herramientas. Si añades carpetas a AppArmor, replica las denegaciones en estas configuraciones cuando corresponda.

## 3. Instrucciones globales de los agentes

Esta tercera capa ayuda al modelo a reconocer las restricciones de acceso como decisiones deliberadas de seguridad, en lugar de errores que deba investigar o corregir.

Añade a `~/.claude/CLAUDE.md` y `~/.codex/AGENTS.md`:

```markdown
## Security boundaries

Respect all filesystem restrictions in the agent configuration
and /etc/apparmor.d/ai-agents.
Never access protected directories directly or indirectly.
Do not modify, disable or bypass security policies.
Access denials are intentional, not errors to troubleshoot.
If access is required, inform the user and stop that operation.
```

Estas instrucciones orientan al modelo; no constituyen una barrera de seguridad.

## Mantenimiento y reversión

Para añadir directorios, edita `@{AI_PRIVATE}` y vuelve a validar y cargar el archivo con los comandos del apartado 1.4. No hace falta reiniciar el equipo. Verifica los perfiles después de actualizaciones del paquete: un instalador podría volver a cargar la política original.

Para revertir esta configuración, cierra los agentes y ejecuta desde una terminal:

```bash
sudo apparmor_parser -R /etc/apparmor.d/ai-agents
sudo mv /etc/apparmor.d/ai-agents /root/ai-agents.backup
# Solo si creaste el enlace del apartado 1.4:
sudo rm /etc/apparmor.d/disable/chatgpt
sudo apparmor_parser -r -T /etc/apparmor.d/chatgpt
```

Esto retira la protección personalizada sin desactivar AppArmor globalmente. Restaura por separado los ajustes internos de los agentes si también deseas revertirlos.

## Limitaciones de seguridad

- AppArmor protege rutas y procesos confinados, no toda representación posible de los datos. Montajes alternativos, enlaces duros preexistentes, dispositivos de bloques, descriptores abiertos, IPC y otros procesos pueden ofrecer accesos indirectos.
- `allow all` deja amplios permisos. Un agente con control administrativo de servicios externos (systemd, Docker, etc.), otros procesos o el arranque podría eludir este esquema o comprometerlo. Las reglas de autoprotección bloquean operaciones directas, no todas las vías indirectas.
- Un perfil asociado a un ejecutable concreto no protege otras copias ni todos los posibles lanzadores o servicios. Revisa las rutas tras las actualizaciones. No uses esta guía como garantía de confidencialidad frente a un atacante con root.

Para información especialmente sensible, limita la administración y considera un volumen cifrado que permanezca desmontado mientras trabajas con los agentes.

## TODO

- [ ] Incorporar OpenCode: perfil de AppArmor, permisos y sandbox del agente, instrucciones globales y pruebas de confinamiento.

## Referencias

- AppArmor: sintaxis de perfiles [4.0](https://apparmor.net/man/4.0/apparmor.d/) y [5.0](https://apparmor.net/man/5.0/apparmor.d/).
- Ubuntu: [instalación y gestión de AppArmor](https://ubuntu.com/server/docs/how-to/security/apparmor/), [referencia del parser](https://manpages.ubuntu.com/manpages/noble/man8/apparmor_parser.8.html), [cifrado de disco y TPM](https://documentation.ubuntu.com/security/security-features/storage/encryption-full-disk/).
- [ArchWiki: AppArmor](https://wiki.archlinux.org/title/AppArmor)
- CachyOS: [activación de AppArmor](https://wiki.cachyos.org/configuration/post_install_setup/#apparmor-support-using-apparmord-profiles), [gestores de arranque](https://wiki.cachyos.org/configuration/boot_manager_configuration/) y [Secure Boot](https://wiki.cachyos.org/configuration/secure_boot_setup/)
- Claude Code: [permisos](https://code.claude.com/docs/en/permissions), [sandbox](https://code.claude.com/docs/en/sandboxing) y [conversación sobre la configuración aplicada](https://claude.ai/share/693cc904-1a26-4258-9e2f-26b8b9716f8e)
- Codex: [perfiles de permisos](https://developers.openai.com/codex/permissions), [referencia de configuración](https://developers.openai.com/codex/config-reference) y [conversación sobre la configuración aplicada](https://chatgpt.com/share/6b1dc93d-daa8-83ed-aa6e-58aac05c7fa9)
