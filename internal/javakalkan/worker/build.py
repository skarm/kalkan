"""Generate the private protocol bindings and package only our own Java classes."""
import hashlib
import os
import re
from pathlib import Path
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parent
SRC = ROOT / "src/kalkan/worker"


GO_TYPES = {"bytes": "[]byte", "secret": "string", "text": "string",
            "int": "int", "bool": "bool", "instant": "*int64", "list": "[][]byte"}
JAVA_TYPES = {"bytes": "byte[]", "secret": "byte[]", "text": "String",
              "int": "int", "bool": "boolean", "instant": "java.util.Date"}
JAVA_DECODERS = {"text": "string", "bool": "bool", "int": "number", "instant": "validationTime"}
GO_ENCODERS = {"text": "[]byte", "secret": "[]byte", "int": "encodeNumber",
               "bool": "encodeBool", "instant": "encodeInstant"}


def fields(tokens):
    return [token.split(":") for token in tokens]


def constant(go, java, name, value, enum=None):
    key = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name).upper()
    go.append(f"const {name} {enum} = {value}" if enum else f"const wire{name} = {value}")
    kind = "String" if str(value).startswith('"') else "int"
    java.append(f"    static final {kind} {key} = {value};")


def enumeration(go, java, name, base, *values):
    GO_TYPES[name] = name
    JAVA_TYPES[name] = JAVA_TYPES[base]
    JAVA_DECODERS[name] = JAVA_DECODERS[base]
    GO_ENCODERS[name] = GO_ENCODERS[base]
    go.append(f"type {name} {GO_TYPES[base]}")
    for item in values:
        key, value = item.split("=")
        constant(go, java, name + key, f'"{value}"' if base == "text" else int(value), name)


def go_fields(args):
    return "\n".join(f"{key} {GO_TYPES[kind]}" for key, kind in args)


def go_values(args):
    return ", ".join(f"{GO_ENCODERS[kind]}(v.{key})" if kind in GO_ENCODERS
                     else f"v.{key}" for key, kind in args)


def go_decode(args):
    values = []
    for i, (key, kind) in enumerate(args):
        expr = {"bytes": f"fields[{i}]", "text": f"string(fields[{i}])", "list": "fields"}[kind]
        values.append(f"{key}: {expr}")
    return ", ".join(values)


def java_fields(args):
    return ", ".join(f"{JAVA_TYPES[kind]} {key}" for key, kind in args)


def java_values(args):
    return ", ".join(f"Arguments.utf8({key})" if kind == "text" else key for key, kind in args)


def mask(args, predicate):
    if len(args) > 16:
        raise ValueError("protocol field mask exceeds 16 bits")
    return " | ".join(f"1 << {i}" for i, (_, kind) in enumerate(args) if predicate(kind)) or "0"


def text_mask(args):
    return mask(args, lambda kind: JAVA_TYPES.get(kind) == "String" or kind == "secret")


def operation(go, java, code, name, inputs, outputs, rules):
    permissions = {
        "session": "sessionRevocation:true,",
        "append": "sessionRevocation:len(v.Existing)!=0,",
        "timestamp": "timestamp:v.Timestamp,",
        "validation": "mode:v.Mode, local:len(v.LocalCRLs)!=0,",
    }
    access = "".join(permissions[rule] for rule in rules)
    if access:
        access = "network:callbackPolicy{" + access + "},"
    count = -1 if outputs and outputs[0][1] == "list" else len(outputs)
    secret = mask(inputs, lambda kind: kind == "secret")
    required = mask(outputs, lambda kind: not kind.endswith("?"))
    outputs = [(key, kind.removesuffix("?")) for key, kind in outputs]
    go.append(f"const wire{name}Code = {code}")
    go.extend([f"type wire{name} struct {{", go_fields(inputs), "}",
               f"func (v wire{name}) request() request {{",
               f'return request{{name:"{name}", opcode:wire{name}Code, outputs:{count}, textMask:{text_mask(inputs)}, secretMask:{secret}, replyTextMask:{text_mask(outputs)}, requiredMask:{required},{access}',
               "fields: [][]byte{" + go_values(inputs) + "}}", "}",
               f"type wire{name}Reply struct {{", go_fields(outputs), "}",
               f"func (v wire{name}) call(c *Operation) (wire{name}Reply, error) {{",
               ("fields" if outputs else "_") + ", err := c.call(v.request())",
               f"if err != nil {{ return wire{name}Reply{{}}, err }}",
               f"return wire{name}Reply{{" + go_decode(outputs) + "}, nil", "}"])
    values = ", ".join(f"Arguments.{JAVA_DECODERS[kind]}(args[{i}])"
                       if kind in JAVA_DECODERS else f"args[{i}]"
                       for i, (_, kind) in enumerate(inputs))
    java.extend([f"    record {name}({java_fields(inputs)}) {{",
                 f"        static final int CODE = {code};",
                 f"        static {name} decode(byte[][] args) throws Failure {{",
                 f"            Arguments.count(args, {len(inputs)});",
                 f"            return new {name}({values});", "        }", "    }"])
    if len(outputs) > 1:
        java.extend([f"    record {name}Reply({java_fields(outputs)}) {{",
                     "        byte[][] encode() {",
                     "            return new byte[][] {" + java_values(outputs) + "};",
                     "        }", "    }"])


def callback(go, java, name, code, inputs, response, outputs):
    constant(go, java, name + "Request", code)
    constant(go, java, name + "Response", response)
    constant(go, java, name + "Fields", str(len(inputs)))
    go.append(f"const wire{name}TextMask = {text_mask(inputs)}")
    for index, (field, _) in enumerate(inputs):
        constant(go, java, name + field + "Index", str(index))
    go.extend([f"type wire{name} struct {{", go_fields(inputs), "}",
               f"func decode{name}(fields [][]byte) wire{name} {{",
               f"return wire{name}{{" + go_decode(inputs) + "}", "}",
               f"type wire{name}Reply struct {{", go_fields(outputs), "}",
               f"func (v wire{name}Reply) encode() [][]byte {{",
               "return [][]byte{" + go_values(outputs) + "}", "}"])
    java.extend([f"    record {name}({java_fields(inputs)}) {{",
                 "        byte[][] encode() {",
                 "            return new byte[][] {" + java_values(inputs) + "};",
                 "        }", "    }"])
    values = ", ".join(f"Arguments.string(args[{i}])" if JAVA_TYPES[kind] == "String" else f"args[{i}]"
                       for i, (_, kind) in enumerate(outputs))
    java.extend([f"    record {name}Reply({java_fields(outputs)}) {{",
                 f"        static {name}Reply decode(byte[][] args) throws Failure {{",
                 f"            Arguments.count(args, {len(outputs)});",
                 f"            return new {name}Reply({values});", "        }", "    }"])


def bindings():
    go = ["// Code generated by worker/build.py. DO NOT EDIT.", "package javakalkan"]
    java = ["// Code generated by build.py. DO NOT EDIT.", "package kalkan.worker;",
            "final class Wire {", "    private Wire() {}"]
    for row in (ROOT / "protocol.txt").read_text().splitlines():
        if not row.strip():
            continue
        tag, *args = row.split()
        if tag == "version":
            constant(go, java, "Version", f'"{args[0]}"')
        elif tag == "enum":
            enumeration(go, java, *args)
        elif tag in ("status", "limit", "sentinel"):
            constant(go, java, *args)
            if args[0] == "MaxCertificates":
                go.append("const MaxCertificates = wireMaxCertificates")
        else:
            split = args.index("->")
            if tag == "callback":
                callback(go, java, args[0], args[1], fields(args[2:split]),
                         args[split+1], fields(args[split+2:]))
            else:
                end = args.index("|") if "|" in args else len(args)
                operation(go, java, tag, args[0], fields(args[1:split]),
                          fields(args[split+1:end]), args[end+1:])
    java.append("}")
    formatted = subprocess.run(["gofmt"], input="\n".join(go), text=True,
                               stdout=subprocess.PIPE, check=True)
    (ROOT.parent / "wire_generated.go").write_bytes(formatted.stdout.encode("utf-8"))
    (SRC / "Wire.java").write_bytes(("\n".join(java) + "\n").encode("utf-8"))


def worker_compiler():
    compiler = os.environ.get("JAVAC", "javac")
    result = subprocess.run([compiler, "-J-XshowSettings:properties", "-version"],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=True)
    properties = dict(re.findall(r"^\s*(java\.(?:runtime\.version|vendor)) = (.+)$",
                                 result.stdout, re.MULTILINE))
    if (properties.get("java.vendor") != "Eclipse Adoptium" or
            properties.get("java.runtime.version") != "17.0.14+7"):
        raise SystemExit("Set JAVAC to Temurin 17.0.14+7 to reproduce the embedded worker")
    return compiler


def build():
    compiler = worker_compiler()
    bindings()
    sources = sorted(SRC.glob("*.java"))
    classpath = os.pathsep.join([os.environ["KALKANCRYPT_JAVA_PROVIDER"],
                                 os.environ["KALKANCRYPT_JAVA_XML_LIBRARIES"]])
    with tempfile.TemporaryDirectory() as work:
        classes = Path(work) / "classes"
        subprocess.run([compiler, "--release", "17", "-encoding",
                        "UTF-8", "-proc:none", "-implicit:none", "-classpath", classpath,
                        "-d", classes, *sources], check=True)
        jar = Path(work) / "worker.jar"
        with zipfile.ZipFile(jar, "w") as archive:
            for path in sorted((classes / "kalkan/worker").glob("*.class")):
                entry = zipfile.ZipInfo(path.relative_to(classes).as_posix())
                entry.create_system = 3  # Fixed ZIP metadata across build hosts.
                archive.writestr(entry, path.read_bytes())
        (ROOT / "worker.jar").write_bytes(jar.read_bytes())
    inputs = [ROOT / "protocol.txt", ROOT.parent / "wire_generated.go", *sources, ROOT / "worker.jar"]
    digest = hashlib.sha256()
    for path in inputs:
        digest.update(path.read_bytes())
    (ROOT / "worker.sha256").write_text(digest.hexdigest() + "\n")


if __name__ == "__main__":
    build()
