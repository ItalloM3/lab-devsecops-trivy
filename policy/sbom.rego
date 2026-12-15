package main

import rego.v1

# Lista de bibliotecas proibidas pela política interna
banned_packages := {"requests", "telnetlib", "pycrypto"}

# Regra 1: Bloqueia se algum componente do SBOM estiver na lista proibida
deny contains msg if {
    some component in input.components
    component.type == "library"
    component.name in banned_packages
    msg := sprintf("VIOLACAO DE POLITICA: O pacote proibido '%s' (versao %s) foi detectado no SBOM.", [component.name, component.version])
}

# Regra 2: Bloqueia se alguma biblioteca nao tiver versao declarada
deny contains msg if {
    some component in input.components
    component.type == "library"
    not component.version
    msg := sprintf("VIOLACAO DE POLITICA: A biblioteca '%s' esta sem versao fixada no SBOM.", [component.name])
}