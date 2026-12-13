{{- define "ella-esim.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ella-esim.fullname" -}}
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

{{- define "ella-esim.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ella-esim.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ella-esim.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "ella-esim.labels" -}}
helm.sh/chart: {{ include "ella-esim.chart" . }}
{{ include "ella-esim.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/component: esim
app.kubernetes.io/part-of: ella-networks
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "ella-esim.headlessServiceName" -}}
{{- printf "%s-headless" (include "ella-esim.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ella-esim.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "ella-esim.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "ella-esim.openshift" -}}
{{- if .Capabilities.APIVersions.Has "security.openshift.io/v1/SecurityContextConstraints" }}true{{ end }}
{{- end }}

{{- define "ella-esim.image" -}}
{{- $tag := printf "%s%s" (default .Chart.AppVersion .Values.image.tag) .Values.image.tagSuffix }}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}
{{- end }}

{{- define "ella-esim.encryptionSecret" -}}
{{- if not ((.Values.config.encryption | default dict).key) }}
{{- default (printf "%s-encryption" (include "ella-esim.fullname" .)) .Values.encryption.secretName }}
{{- end }}
{{- end }}

{{- define "ella-esim.validate" -}}
{{- $configured := (.Values.config.encryption | default dict) }}
{{- if and .Values.encryption.secretName $configured.key }}
{{- fail "encryption.secretName and config.encryption.key both set the encryption key: keep one" }}
{{- end }}
{{- if and .Values.encryption.previousSecretName (eq .Values.encryption.previousSecretName (include "ella-esim.encryptionSecret" .)) }}
{{- fail "encryption.previousSecretName must name another Secret than the encryption key's" }}
{{- end }}
{{- if and .Values.encryption.previousSecretName $configured.previous_key }}
{{- fail "encryption.previousSecretName and config.encryption.previous_key both set the previous encryption key: keep one" }}
{{- end }}
{{- end }}

{{- define "ella-esim.config" -}}
{{- $base := dict
  "db" (dict "path" "/data/esim.db")
  "api" (dict "address" "0.0.0.0" "port" 5040)
}}
{{- $encryption := dict }}
{{- if include "ella-esim.encryptionSecret" . }}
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

{{- define "ella-esim.apiScheme" -}}
{{- if .Values.api.tls.secretName }}HTTPS{{ else }}HTTP{{ end }}
{{- end }}
