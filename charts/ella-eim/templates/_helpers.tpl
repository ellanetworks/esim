{{- define "ella-eim.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ella-eim.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "ella-eim.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ella-eim.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ella-eim.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "ella-eim.labels" -}}
helm.sh/chart: {{ include "ella-eim.chart" . }}
{{ include "ella-eim.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/component: eim
app.kubernetes.io/part-of: ella-networks
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "ella-eim.headlessServiceName" -}}
{{- printf "%s-headless" (include "ella-eim.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ella-eim.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "ella-eim.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "ella-eim.openshift" -}}
{{- if .Capabilities.APIVersions.Has "security.openshift.io/v1/SecurityContextConstraints" }}true{{ end }}
{{- end }}

{{- define "ella-eim.image" -}}
{{- $tag := printf "%s%s" (default .Chart.AppVersion .Values.image.tag) .Values.image.tagSuffix }}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}
{{- end }}

{{- define "ella-eim.encryptionSecret" -}}
{{- if not ((.Values.config.encryption | default dict).key) }}
{{- default (printf "%s-encryption" (include "ella-eim.fullname" .)) .Values.encryption.secretName }}
{{- end }}
{{- end }}

{{- define "ella-eim.signingSecret" -}}
{{- if not .Values.config.signing }}
{{- default (printf "%s-signing" (include "ella-eim.fullname" .)) .Values.signing.secretName }}
{{- end }}
{{- end }}

{{- define "ella-eim.validate" -}}
{{- $configured := (.Values.config.encryption | default dict) }}
{{- if and .Values.encryption.secretName $configured.key }}
{{- fail "encryption.secretName and config.encryption.key both set the encryption key: keep one" }}
{{- end }}
{{- if and .Values.encryption.previousSecretName (eq .Values.encryption.previousSecretName (include "ella-eim.encryptionSecret" .)) }}
{{- fail "encryption.previousSecretName must name another Secret than the encryption key's" }}
{{- end }}
{{- if and .Values.encryption.previousSecretName $configured.previous_key }}
{{- fail "encryption.previousSecretName and config.encryption.previous_key both set the previous encryption key: keep one" }}
{{- end }}
{{- if and .Values.signing.secretName .Values.config.signing }}
{{- fail "signing.secretName and config.signing both set the eIM signing key: keep one" }}
{{- end }}
{{- if not .Values.eim.id }}
{{- fail "eim.id is required" }}
{{- end }}
{{- if not .Values.esipa.tls.secretName }}
{{- fail "esipa.tls.secretName is required" }}
{{- end }}
{{- if not .Values.trust.ci.secretName }}
{{- fail "trust.ci.secretName is required" }}
{{- end }}
{{- if not .Values.trust.ci.certificates }}
{{- fail "trust.ci.certificates needs at least one key" }}
{{- end }}
{{- end }}

{{- define "ella-eim.config" -}}
{{- $identity := dict "id" .Values.eim.id "id_type" .Values.eim.idType }}
{{- with .Values.eim.fqdn }}
{{- $_ := set $identity "fqdn" . }}
{{- end }}
{{- $ci := list }}
{{- range .Values.trust.ci.certificates }}
{{- $ci = append $ci (printf "/secrets/ci/%s" .) }}
{{- end }}
{{- $trust := dict "ci_certificates" $ci }}
{{- if .Values.trust.ci.crlFiles }}
{{- $crls := list }}
{{- range .Values.trust.ci.crlFiles }}
{{- $crls = append $crls (printf "/secrets/ci/%s" .) }}
{{- end }}
{{- $_ := set $trust "crl_files" $crls }}
{{- end }}
{{- $base := dict
  "db" (dict "path" "/data/eim.db")
  "api" (dict "address" "0.0.0.0" "port" 5050)
  "eim" $identity
  "esipa" (dict "address" "0.0.0.0" "port" 5051 "tls" (dict "cert" "/tls/esipa/tls.crt" "key" "/tls/esipa/tls.key"))
  "trust" $trust
}}
{{- if include "ella-eim.signingSecret" . }}
{{- $_ := set $base "signing" (dict "type" "file" "file" (dict "path" "/secrets/signing/key")) }}
{{- end }}
{{- $encryption := dict }}
{{- if include "ella-eim.encryptionSecret" . }}
{{- $_ := set $encryption "key" (dict "type" "file" "file" (dict "path" "/secrets/encryption/key")) }}
{{- end }}
{{- if .Values.encryption.previousSecretName }}
{{- $_ := set $encryption "previous_key" (dict "type" "file" "file" (dict "path" "/secrets/encryption-previous/key")) }}
{{- end }}
{{- if $encryption }}
{{- $_ := set $base "encryption" $encryption }}
{{- end }}
{{- if .Values.api.tls.secretName }}
{{- $_ := set $base.api "tls" (dict "cert" "/tls/api/tls.crt" "key" "/tls/api/tls.key") }}
{{- end }}
{{- toYaml (mustMergeOverwrite $base (deepCopy .Values.config)) }}
{{- end }}

{{- define "ella-eim.apiScheme" -}}
{{- if .Values.api.tls.secretName }}HTTPS{{ else }}HTTP{{ end }}
{{- end }}
