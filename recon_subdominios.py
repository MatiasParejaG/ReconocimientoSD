#!/usr/bin/env python3
"""
recon_subdominios.py
Herramienta de reconocimiento y recolección de subdominios para Kali Linux 2025.x
Seguridad Informática - 05
Herramientas: Sublist3r, Amass, theHarvester, DNSRecon, Knockpy
"""

import subprocess
import sys
import os
import re
import json
import tempfile
import time
import argparse
from datetime import datetime
from pathlib import Path

# ──────────────────────────────────────────────────────────
# Colores ANSI para output en terminal
# ──────────────────────────────────────────────────────────
class Color:
    RESET   = "\033[0m"
    BOLD    = "\033[1m"
    RED     = "\033[91m"
    GREEN   = "\033[92m"
    YELLOW  = "\033[93m"
    CYAN    = "\033[96m"
    MAGENTA = "\033[95m"
    GREY    = "\033[90m"

def banner():
    print(f"""
{Color.CYAN}{Color.BOLD}
╔══════════════════════════════════════════════════════════╗
║          RECON DE SUBDOMINIOS - Ciberseguridad           ║
║    Sublist3r · Amass · theHarvester · DNSRecon · Knockpy ║
╚══════════════════════════════════════════════════════════╝
{Color.RESET}""")

def info(msg):    print(f"{Color.CYAN}[*]{Color.RESET} {msg}")
def success(msg): print(f"{Color.GREEN}[+]{Color.RESET} {msg}")
def warn(msg):    print(f"{Color.YELLOW}[!]{Color.RESET} {msg}")
def error(msg):   print(f"{Color.RED}[-]{Color.RESET} {msg}")
def section(msg): print(f"\n{Color.MAGENTA}{Color.BOLD}{'─'*55}\n    {msg}\n{'─'*55}{Color.RESET}")

# ──────────────────────────────────────────────────────────
# Validación básica de dominio
# ──────────────────────────────────────────────────────────
def validar_dominio(dominio: str) -> bool:
    patron = re.compile(
        r'^(?:[a-zA-Z0-9]'
        r'(?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)'
        r'+[a-zA-Z]{2,}$'
    )
    return bool(patron.match(dominio))

# ──────────────────────────────────────────────────────────
# Extractor genérico de subdominios de texto plano
# ──────────────────────────────────────────────────────────
def extraer_subdominios(texto: str, dominio: str) -> set:
    """
    Extrae subdominios válidos del texto usando regex.
    Filtra solo las líneas/tokens que sean subdominios del dominio objetivo.
    """
    dominio_escaped = re.escape(dominio)
    patron = re.compile(
        r'(?:[a-zA-Z0-9_\-]+\.)+' + dominio_escaped,
        re.IGNORECASE
    )
    encontrados = patron.findall(texto)
    return {s.lower().strip() for s in encontrados}

# ──────────────────────────────────────────────────────────
# Ejecutor de comandos con reintentos
# ──────────────────────────────────────────────────────────
def ejecutar_comando(cmd: list, timeout: int = 300, reintentos: int = 2) -> tuple[bool, str]:
    """
    Ejecuta un comando externo con reintentos.
    Retorna (éxito: bool, output: str)
    """
    for intento in range(1, reintentos + 1):
        try:
            info(f"Ejecutando (intento {intento}/{reintentos}): {' '.join(cmd)}")
            resultado = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                env={**os.environ, "PYTHONUNBUFFERED": "1"}
            )
            stdout = resultado.stdout or ""
            stderr = resultado.stderr or ""
            salida_combinada = stdout + "\n" + stderr

            if resultado.returncode == 0:
                return True, salida_combinada
            else:
                warn(f"Código de retorno: {resultado.returncode}")
                # Aún así intentamos extraer subdominios del output parcial
                if stdout.strip():
                    return True, salida_combinada
                warn(f"stderr: {stderr[:300]}")
        except subprocess.TimeoutExpired:
            warn(f"Timeout alcanzado ({timeout}s) en intento {intento}")
        except FileNotFoundError:
            error(f"Comando no encontrado: {cmd[0]}")
            return False, f"Herramienta '{cmd[0]}' no encontrada. ¿Está instalada?"
        except Exception as e:
            warn(f"Error inesperado en intento {intento}: {e}")
        
        if intento < reintentos:
            time.sleep(3)

    return False, "Todos los intentos fallaron."

# ──────────────────────────────────────────────────────────
# ── HERRAMIENTA 1: Sublist3r
# ──────────────────────────────────────────────────────────
def run_sublist3r(dominio: str, outdir: Path) -> set:
    section("Sublist3r")
    outfile = outdir / "sublist3r_raw.txt"
    cmd = ["sublist3r", "-d", dominio, "-o", str(outfile), "-n"]
    ok, salida = ejecutar_comando(cmd, timeout=240)

    subdominios = set()

    # Intentar leer archivo de salida si fue creado
    if outfile.exists():
        contenido = outfile.read_text(errors="ignore")
        subdominios |= extraer_subdominios(contenido, dominio)

    # También parsear stdout/stderr por si acaso
    subdominios |= extraer_subdominios(salida, dominio)

    if not ok and not subdominios:
        warn(f"Sublist3r no produjo resultados: {salida[:200]}")
    else:
        success(f"Sublist3r → {len(subdominios)} subdominios encontrados")

    return subdominios

# ──────────────────────────────────────────────────────────
# ── HERRAMIENTA 2: Amass
# ──────────────────────────────────────────────────────────
def run_amass(dominio: str, outdir: Path) -> set:
    section("Amass")
    outfile = outdir / "amass_raw.txt"
    cmd = ["amass", "enum", "-passive", "-d", dominio, "-o", str(outfile)]
    ok, salida = ejecutar_comando(cmd, timeout=300)

    subdominios = set()

    if outfile.exists():
        contenido = outfile.read_text(errors="ignore")
        subdominios |= extraer_subdominios(contenido, dominio)

    subdominios |= extraer_subdominios(salida, dominio)

    if not ok and not subdominios:
        warn(f"Amass no produjo resultados útiles: {salida[:200]}")
    else:
        success(f"Amass → {len(subdominios)} subdominios encontrados")

    return subdominios

# ──────────────────────────────────────────────────────────
# ── HERRAMIENTA 3: theHarvester
# ──────────────────────────────────────────────────────────
def run_theharvester(dominio: str, outdir: Path) -> set:
    section("theHarvester")
    outfile_xml  = outdir / "theharvester_raw.xml"
    outfile_json = outdir / "theharvester_raw.json"

    # theHarvester tiene distintos nombres según la versión/instalación en Kali
    nombres_posibles = ["theHarvester", "theharvester"]
    cmd_base = None
    for nombre in nombres_posibles:
        resultado = subprocess.run(["which", nombre], capture_output=True, text=True)
        if resultado.returncode == 0:
            cmd_base = nombre
            break

    if not cmd_base:
        warn("theHarvester no encontrado en PATH. Saltando herramienta.")
        return set()

    # Intentar con salida JSON primero (versiones modernas)
    cmd = [
        cmd_base, "-d", dominio,
        "-b", "baidu,bing,crtsh,dnsdumpster,hackertarget,rapiddns,sublist3r",
        "-f", str(outdir / "theharvester_raw")
    ]
    ok, salida = ejecutar_comando(cmd, timeout=240)

    subdominios = set()

    # Parsear JSON si existe
    if outfile_json.exists():
        try:
            datos = json.loads(outfile_json.read_text(errors="ignore"))
            hosts = datos.get("hosts", []) or datos.get("Hosts", [])
            for h in hosts:
                # Puede venir como "sub.dominio.com:IP" o solo el host
                h_limpio = str(h).split(":")[0].strip()
                if dominio in h_limpio:
                    subdominios.add(h_limpio.lower())
        except (json.JSONDecodeError, Exception) as e:
            warn(f"Error parseando JSON de theHarvester: {e}")

    # Parsear XML si existe
    if outfile_xml.exists():
        contenido_xml = outfile_xml.read_text(errors="ignore")
        subdominios |= extraer_subdominios(contenido_xml, dominio)

    # Parsear stdout de todas formas
    subdominios |= extraer_subdominios(salida, dominio)

    if not ok and not subdominios:
        warn(f"theHarvester no produjo resultados: {salida[:200]}")
    else:
        success(f"theHarvester → {len(subdominios)} subdominios encontrados")

    return subdominios

# ──────────────────────────────────────────────────────────
# ── HERRAMIENTA 4: DNSRecon
# ──────────────────────────────────────────────────────────
def run_dnsrecon(dominio: str, outdir: Path) -> set:
    section("DNSRecon")
    outfile_json = outdir / "dnsrecon_raw.json"
    # -t brt = brute force con wordlist estándar; -t std = enumeración estándar
    cmd = [
        "dnsrecon", "-d", dominio,
        "-t", "std,crt",
        "--json", str(outfile_json)
    ]
    ok, salida = ejecutar_comando(cmd, timeout=240)

    subdominios = set()

    # Parsear JSON de dnsrecon
    if outfile_json.exists():
        try:
            datos = json.loads(outfile_json.read_text(errors="ignore"))
            for registro in datos:
                if isinstance(registro, dict):
                    nombre = registro.get("name", "") or registro.get("Name", "")
                    if nombre and dominio in nombre:
                        subdominios.add(nombre.lower().strip("."))
        except (json.JSONDecodeError, Exception) as e:
            warn(f"Error parseando JSON de DNSRecon: {e}")

    # Parsear stdout también
    subdominios |= extraer_subdominios(salida, dominio)

    if not ok and not subdominios:
        warn(f"DNSRecon no produjo resultados útiles: {salida[:200]}")
    else:
        success(f"DNSRecon → {len(subdominios)} subdominios encontrados")

    return subdominios

# ──────────────────────────────────────────────────────────
# ── HERRAMIENTA 5: Knockpy
# ──────────────────────────────────────────────────────────
def run_knockpy(dominio: str, outdir: Path) -> set:
    section("Knockpy")

    # Knockpy puede tener distintas formas de invocación
    nombres_posibles = ["knockpy", "knock"]
    cmd_base = None
    for nombre in nombres_posibles:
        r = subprocess.run(["which", nombre], capture_output=True, text=True)
        if r.returncode == 0:
            cmd_base = nombre
            break

    # Si no está en PATH, intentar como módulo Python
    if not cmd_base:
        r = subprocess.run(
            [sys.executable, "-m", "knockpy", "--help"],
            capture_output=True, text=True
        )
        if r.returncode == 0:
            cmd_base = f"{sys.executable} -m knockpy"
        else:
            warn("Knockpy no encontrado. Saltando herramienta.")
            return set()

    # Construir comando con salida JSON
    outfile_json = outdir / f"knockpy_{dominio.replace('.', '_')}.json"

    if " " in cmd_base:
        # Es llamada como módulo python
        cmd = [sys.executable, "-m", "knockpy", dominio, "--json"]
    else:
        cmd = [cmd_base, dominio, "--json"]

    ok, salida = ejecutar_comando(cmd, timeout=300)

    subdominios = set()

    # Knockpy puede escribir JSON en el directorio actual con nombre del dominio
    posibles_json = list(outdir.glob(f"*{dominio.split('.')[0]}*.json")) + \
                    list(Path(".").glob(f"*{dominio.split('.')[0]}*.json"))

    for json_path in posibles_json:
        try:
            datos = json.loads(json_path.read_text(errors="ignore"))
            # Estructura varía según versión: dict con subdominios como keys, o lista
            if isinstance(datos, dict):
                for key in datos:
                    if dominio in key:
                        subdominios.add(key.lower().strip())
            elif isinstance(datos, list):
                for item in datos:
                    if isinstance(item, dict):
                        nombre = item.get("domain", "") or item.get("subdomain", "")
                        if nombre and dominio in nombre:
                            subdominios.add(nombre.lower().strip())
        except Exception as e:
            warn(f"Error parseando JSON de Knockpy ({json_path}): {e}")

    # Parsear stdout de todas formas
    subdominios |= extraer_subdominios(salida, dominio)

    if not ok and not subdominios:
        warn(f"Knockpy no produjo resultados: {salida[:200]}")
    else:
        success(f"Knockpy → {len(subdominios)} subdominios encontrados")

    return subdominios

# ──────────────────────────────────────────────────────────
# Consolidación y escritura del archivo final
# ──────────────────────────────────────────────────────────
def consolidar_y_guardar(todos: set, dominio: str, outdir: Path) -> Path:
    # Limpiar y filtrar: solo subdominios válidos del dominio objetivo
    limpios = set()
    for s in todos:
        s = s.strip().strip(".").lower()
        if s and dominio in s and s != dominio:
            limpios.add(s)

    ordenados = sorted(limpios)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    nombre_archivo = f"subdominios_{dominio}_{timestamp}.txt"
    ruta_final = outdir / nombre_archivo

    with open(ruta_final, "w") as f:
        f.write(f"# Subdominios de: {dominio}\n")
        f.write(f"# Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"# Total únicos: {len(ordenados)}\n")
        f.write(f"# Herramientas: Sublist3r, Amass, theHarvester, DNSRecon, Knockpy\n")
        f.write("#" + "─" * 50 + "\n")
        for sub in ordenados:
            f.write(sub + "\n")

    return ruta_final

# ──────────────────────────────────────────────────────────
# MAIN
# ──────────────────────────────────────────────────────────
def main():
    banner()

    parser = argparse.ArgumentParser(
        description="Recolección y consolidación de subdominios - Herramienta de pentesting"
    )
    parser.add_argument(
        "dominio",
        nargs="?",
        help="Dominio objetivo (ej: ejemplo.com)"
    )
    parser.add_argument(
        "-o", "--output",
        default="./recon_output",
        help="Directorio de salida (default: ./recon_output)"
    )
    parser.add_argument(
        "--tools",
        nargs="+",
        choices=["sublist3r", "amass", "theharvester", "dnsrecon", "knockpy"],
        default=["sublist3r", "amass", "theharvester", "dnsrecon", "knockpy"],
        help="Seleccionar herramientas específicas (default: todas)"
    )
    args = parser.parse_args()

    # Solicitar dominio si no se pasó como argumento
    dominio = args.dominio
    if not dominio:
        dominio = input(f"{Color.BOLD}Ingresa el dominio objetivo: {Color.RESET}").strip()

    if not validar_dominio(dominio):
        error(f"'{dominio}' no parece un dominio válido.")
        sys.exit(1)

    # Crear directorios de salida
    outdir = Path(args.output) / dominio
    outdir.mkdir(parents=True, exist_ok=True)
    info(f"Dominio objetivo: {Color.BOLD}{dominio}{Color.RESET}")
    info(f"Directorio de trabajo: {outdir}")
    info(f"Herramientas seleccionadas: {', '.join(args.tools)}")

    # ── Ejecutar herramientas ──
    todos_subdominios = set()
    resultados_por_herramienta = {}

    herramientas_map = {
        "sublist3r":    lambda: run_sublist3r(dominio, outdir),
        "amass":        lambda: run_amass(dominio, outdir),
        "theharvester": lambda: run_theharvester(dominio, outdir),
        "dnsrecon":     lambda: run_dnsrecon(dominio, outdir),
        "knockpy":      lambda: run_knockpy(dominio, outdir),
    }

    for nombre_tool in args.tools:
        try:
            resultado = herramientas_map[nombre_tool]()
            resultados_por_herramienta[nombre_tool] = len(resultado)
            todos_subdominios |= resultado
        except Exception as e:
            error(f"Error inesperado en {nombre_tool}: {e}")
            resultados_por_herramienta[nombre_tool] = 0

    # ── Consolidar ──
    section("Consolidación de resultados")
    ruta_final = consolidar_y_guardar(todos_subdominios, dominio, outdir)

    # ── Resumen final ──
    print(f"\n{Color.GREEN}{Color.BOLD}{'═'*55}")
    print(f"  RESUMEN DE RECONOCIMIENTO")
    print(f"{'═'*55}{Color.RESET}")
    for tool, count in resultados_por_herramienta.items():
        estado = f"{Color.GREEN}{count} subdominios{Color.RESET}" if count > 0 else f"{Color.YELLOW}0 / sin resultados{Color.RESET}"
        print(f"  {tool:<16} → {estado}")

    total_unicos = sum(1 for line in ruta_final.read_text().splitlines() if line and not line.startswith("#"))
    print(f"\n{Color.CYAN}  Total únicos consolidados: {Color.BOLD}{total_unicos}{Color.RESET}")
    print(f"{Color.CYAN}  Archivo final:{Color.RESET} {Color.BOLD}{ruta_final}{Color.RESET}\n")

if __name__ == "__main__":
    main()
