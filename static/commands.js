/* Explicaciones prehechas (en español) de lo que buscan los atacantes con cada comando.
 * No usa IA: es un diccionario fijo. Primero se buscan patrones específicos en todo el
 * comando y después se explica cada comando base de la cadena (a; b && c | d).
 */
(function () {
  "use strict";

  // Patrones específicos (se revisan sobre la línea completa, en orden).
  const PATTERNS = [
    // --- Redis falso (puerto 6379) ---
    [/^\s*config\s+set\s+dir\b/i, "Redis: cambia la carpeta donde Redis guarda sus datos (p. ej. a /root/.ssh o a la carpeta de cron) para escribir ahí un archivo propio."],
    [/^\s*config\s+set\s+dbfilename\b/i, "Redis: cambia el nombre del archivo de datos (p. ej. a 'authorized_keys' o 'root') para que al guardar se convierta en una llave SSH o una tarea cron."],
    [/^\s*(slaveof|replicaof)\b/i, "Redis: intenta convertir este Redis en copia de un servidor del atacante para cargarle un módulo malicioso. Nunca nos conectamos a él."],
    [/^\s*module\s+load\b/i, "Redis: intenta cargar un módulo (.so) malicioso para ejecutar comandos del sistema."],
    [/^\s*(flushall|flushdb)\b/i, "Redis: borra todos los datos (antes de escribir su payload o para sabotear)."],
    [/^\s*(info|ping|dbsize|keys)\b/i, "Redis: reconocimiento, revisa si el Redis responde sin contraseña y qué versión es."],
    [/^\s*(bgsave|save)\b/i, "Redis: fuerza a guardar a disco, que es cuando su payload (cron o llave SSH) quedaría escrito."],
    [/\.secret|btc_wallet|wallet\.dat|\.bitcoin|electrum|seed|mnemonic/i, "Busca carteras de criptomonedas (frases semilla, wallet.dat) para vaciarlas. Aquí cayó en un cebo: todo es falso."],
    [/exchange_api|binance|coinbase|kraken/i, "Busca llaves de exchanges de cripto para operar o retirar fondos con la cuenta de la víctima."],
    [/id_rsa|\.ssh\/id_/i, "Roba llaves SSH privadas para saltar a otros servidores sin contraseña."],
    [/(^|\s)find\s/, "Busca archivos por nombre en todo el disco (carteras, llaves, respaldos…)."],
    [/sudo\s+-l/, "Revisa qué puede ejecutar como administrador."],
    [/TelegramDesktop|tdata|D877F783D5D3EF8C/i, "Robo de Telegram: busca sesiones guardadas de Telegram Desktop (el archivo D877F783D5D3EF8C es la llave de la sesión) para entrar a la cuenta sin contraseña."],
    [/ttyGSM|ttyUSB|smsd|\/dev\/modem|qmuxd|simman|spool\/sms/i, "Busca módems GSM o gateways de SMS para usar el servidor como enviador de spam o fraudes por SMS."],
    [/^\s*\/(ip|system|interface)\s/, "Comando de routers MikroTik (RouterOS): el bot prueba si entró a un router en vez de a un servidor Linux."],
    [/echo\s+\S+\s*\|\s*cat\s+-n/, "Prueba anti-honeypot: verifica que la terminal procese tuberías y opciones como una shell real."],
    [/grep\s+['"]?\[Mm\]iner/, "Busca si ya hay otro minero corriendo, para matarlo y quedarse con la CPU."],
    [/^\s*locate\s/, "Busca un archivo por nombre en todo el disco (aquí, un archivo de sesión de Telegram)."],
    [/stratum\+tcp|xmrig|minerd|cpuminer|monero|supportxmr|c3pool/i, "Minería de criptomonedas: quiere usar tu CPU para minar Monero a su favor."],
    [/busybox\s+[A-Z]{3,}/, "Prueba anti-honeypot de botnets tipo Mirai: llama un 'applet' inventado para ver si el servidor responde como un busybox real."],
    [/authorized_keys/, "Persistencia: mete su propia llave SSH para volver a entrar sin contraseña aunque la cambies."],
    [/history\s+-c|unset\s+HISTFILE|HISTFILE=\/dev\/null|HISTSIZE=0/i, "Borrado de huellas: limpia el historial para que no veas qué comandos ejecutó."],
    [/chpasswd|passwd\b/, "Cambia contraseñas para quedarse con la cuenta y dejarte fuera."],
    [/\/proc\/cpuinfo|lscpu|nproc/, "Reconocimiento de hardware: mide cuántos núcleos y qué CPU tienes (típico antes de instalar un minero)."],
    [/free\s+-m|\/proc\/meminfo/, "Reconocimiento: revisa cuánta memoria RAM tiene el servidor."],
    [/\.env\b|\.aws|credentials|id_rsa|\/etc\/shadow/, "Robo de credenciales: busca contraseñas, llaves de API o llaves SSH guardadas en archivos."],
    [/(wget|curl|tftp|ftpget)\b.*(\|\s*(ba)?sh|;\s*(ba)?sh\s)/, "Descarga y ejecuta un script remoto de un solo golpe (instalador de malware)."],
    [/chmod\s+(\+x|[0-7]?7[0-7]{2})/, "Da permisos de ejecución a un archivo, normalmente el malware que acaba de descargar."],
    [/iptables\s+-F|ufw\s+disable/, "Desactiva el firewall para que nada bloquee su conexión o su malware."],
    [/crontab\s+-l/, "Revisa las tareas programadas (para ver qué corre el servidor o competir con otro malware)."],
    [/crontab|\/etc\/cron/, "Persistencia: programa una tarea para que su malware se vuelva a ejecutar solo."],
    [/useradd|adduser|usermod/, "Persistencia: crea o modifica un usuario para tener su propia cuenta en el servidor."],
    [/systemctl\s+(enable|start)|\/etc\/init\.d|rc\.local/, "Persistencia: registra un servicio para que su programa arranque con el sistema."],
    [/rm\s+(-\w+\s+)*\/var\/log|>\s*\/var\/log|shred/, "Borrado de huellas: elimina los logs del sistema."],
    [/^\s*(enable|system|shell|sh|linuxshell)\s*$/, "Comandos de routers/IoT que los bots tipo Mirai prueban para salir del menú del dispositivo y llegar a una shell."],
    [/(^|[\s;&|])\.\/\S+|\/tmp\/\S+$/, "Ejecuta un programa que el atacante dejó en el disco (muy probablemente malware)."],
  ];

  // Explicación por comando base.
  const ROUTER = "Comando de routers/cámaras IP: los bots tipo Mirai lo prueban para salir del menú del dispositivo y llegar a una shell.";
  const BASE = {
    enable: ROUTER, system: ROUTER, shell: ROUTER, linuxshell: ROUTER,
    uname: "Pregunta qué sistema operativo, kernel y arquitectura tiene el servidor.",
    whoami: "Comprueba con qué usuario entró (¿es root?).",
    id: "Muestra su usuario y grupos, para saber qué privilegios tiene.",
    w: "Mira quién más está conectado al servidor en este momento.",
    who: "Mira quién más está conectado al servidor.",
    uptime: "Ve cuánto tiempo lleva encendido el servidor (los honeypots suelen tener uptime corto).",
    hostname: "Lee el nombre de la máquina.",
    pwd: "Muestra en qué carpeta está.",
    ls: "Lista archivos: explora qué hay en el servidor.",
    cd: "Se mueve de carpeta, normalmente a /tmp donde puede escribir.",
    cat: "Lee el contenido de un archivo.",
    echo: "Imprime texto; a veces lo usa para escribir archivos o comprobar que la shell responde.",
    printf: "Imprime texto con formato; los bots lo usan para escribir binarios o comprobar la shell.",
    ps: "Lista los procesos en ejecución (busca otros mineros o herramientas de seguridad).",
    top: "Ve el uso de CPU y procesos en tiempo real.",
    free: "Revisa la memoria RAM disponible.",
    df: "Revisa el espacio en disco.",
    nproc: "Cuenta los núcleos de CPU (cuánto podría minar).",
    lscpu: "Detalla el modelo de CPU.",
    wget: "Descarga un archivo de internet (en el honeypot sólo se registra la URL, nunca se descarga).",
    curl: "Descarga o envía datos por HTTP (en el honeypot sólo se registra la URL).",
    tftp: "Descarga por TFTP, método típico de botnets en routers y cámaras IP.",
    ftpget: "Descarga por FTP, típico de botnets IoT.",
    chmod: "Cambia permisos de un archivo.",
    chown: "Cambia el dueño de un archivo.",
    rm: "Borra archivos (a veces para eliminar evidencia o malware de la competencia).",
    mkdir: "Crea una carpeta para guardar sus herramientas.",
    touch: "Crea un archivo vacío o cambia su fecha.",
    cp: "Copia archivos.",
    mv: "Mueve o renombra archivos (p. ej. para esconder malware con nombre de proceso legítimo).",
    history: "Mira o borra el historial de comandos.",
    crontab: "Lee o modifica las tareas programadas.",
    export: "Define variables de entorno.",
    unset: "Borra variables de entorno (p. ej. HISTFILE para no dejar historial).",
    kill: "Termina procesos (a veces mata mineros de otros atacantes).",
    pkill: "Termina procesos por nombre (suele matar mineros de la competencia).",
    killall: "Termina procesos por nombre.",
    netstat: "Lista conexiones y puertos abiertos.",
    ss: "Lista conexiones y puertos abiertos.",
    ifconfig: "Muestra las interfaces de red y las IPs del servidor.",
    ip: "Muestra la configuración de red.",
    systemctl: "Administra servicios del sistema.",
    service: "Administra servicios del sistema.",
    iptables: "Modifica el firewall.",
    ufw: "Modifica el firewall de Ubuntu.",
    busybox: "Herramienta multiuso de dispositivos IoT; las botnets la usan para todo.",
    sh: "Abre una shell o ejecuta un script.",
    bash: "Abre una shell o ejecuta un script.",
    sudo: "Intenta ejecutar como administrador.",
    su: "Intenta cambiarse de usuario (normalmente a root).",
    passwd: "Cambia una contraseña.",
    chpasswd: "Cambia contraseñas en lote.",
    useradd: "Crea un usuario nuevo.",
    grep: "Filtra texto buscando algo específico.",
    awk: "Extrae columnas de texto.",
    head: "Muestra sólo las primeras líneas.",
    tail: "Muestra sólo las últimas líneas.",
    wc: "Cuenta líneas, palabras o bytes.",
    which: "Comprueba si existe un programa (p. ej. wget o curl) antes de usarlo.",
    find: "Busca archivos en el disco.",
    tar: "Empaqueta o desempaqueta archivos.",
    python: "Ejecuta código Python.",
    python3: "Ejecuta código Python.",
    perl: "Ejecuta código Perl (muchos bots viejos están escritos en Perl).",
    nohup: "Deja un programa corriendo aunque se desconecte.",
    exit: "Cierra la sesión.",
    logout: "Cierra la sesión.",
    clear: "Limpia la pantalla.",
    sleep: "Espera unos segundos.",
    docker: "Interactúa con contenedores Docker (algunos ataques buscan escapar o abusar de Docker).",
    nvidia_smi: "Busca tarjetas gráficas para minar.",
    "nvidia-smi": "Busca tarjetas gráficas para minar.",
    lspci: "Lista el hardware (busca GPUs para minar).",
    dmidecode: "Lee información del hardware (detecta si es una máquina virtual).",
    last: "Mira los últimos inicios de sesión.",
    scp: "Copia archivos por SSH.",
    ssh: "Intenta saltar a otro servidor desde aquí.",
    base64: "Codifica/decodifica texto; se usa para esconder scripts maliciosos.",
    openssl: "Herramienta de cifrado; a veces se usa para descargar o descifrar payloads.",
  };

  const PREFIX = new Set(["sudo", "nohup", "env", "time", "exec", "command", "nice", "timeout"]);
  const UNKNOWN = "Comando poco común: revisa el replay de la sesión para ver el contexto.";

  function baseCommands(cmd) {
    const out = [];
    String(cmd).split(/\|\||&&|[;|&\n]/).forEach((part) => {
      const toks = part.trim().split(/\s+/).filter(Boolean);
      while (toks.length && (PREFIX.has(toks[0]) || /^[A-Za-z_]\w*=/.test(toks[0]))) toks.shift();
      if (!toks.length) return;
      let name = toks[0].split("/").pop();
      if (name === "busybox" && toks[1] && /^[a-z]+$/.test(toks[1])) name = toks[1];
      if (!out.includes(name)) out.push(name);
    });
    return out;
  }

  /** Devuelve hasta dos explicaciones (las más relevantes) para un comando. */
  function explainCommand(cmd) {
    const text = String(cmd || "");
    const found = [];
    for (const [rx, why] of PATTERNS) {
      if (rx.test(text) && !found.includes(why)) found.push(why);
      if (found.length >= 2) return found;
    }
    for (const name of baseCommands(text)) {
      const why = BASE[name];
      if (why && !found.includes(why)) found.push(why);
      if (found.length >= 2) break;
    }
    return found.length ? found : [UNKNOWN];
  }

  window.explainCommand = explainCommand;
})();
