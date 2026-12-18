{{- define "ella-smdpp.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ella-smdpp.fullname" -}}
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

{{- define "ella-smdpp.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ella-smdpp.selectorLabels" -}}
app.kubernetes.io/name: {{ include "ella-smdpp.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "ella-smdpp.labels" -}}
helm.sh/chart: {{ include "ella-smdpp.chart" . }}
{{ include "ella-smdpp.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/component: smdpp
app.kubernetes.io/part-of: ella-networks
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "ella-smdpp.headlessServiceName" -}}
{{- printf "%s-headless" (include "ella-smdpp.fullname" .) | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "ella-smdpp.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "ella-smdpp.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{- define "ella-smdpp.openshift" -}}
{{- if .Capabilities.APIVersions.Has "security.openshift.io/v1/SecurityContextConstraints" }}true{{ end }}
{{- end }}

{{- define "ella-smdpp.image" -}}
{{- $tag := printf "%s%s" (default .Chart.AppVersion .Values.image.tag) .Values.image.tagSuffix }}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}
{{- end }}

{{- define "ella-smdpp.encryptionSecret" -}}
{{- if not ((.Values.config.encryption | default dict).key) }}
{{- default (printf "%s-encryption" (include "ella-smdpp.fullname" .)) .Values.encryption.secretName }}
{{- end }}
{{- end }}

{{- define "ella-smdpp.validate" -}}
{{- $configured := (.Values.config.encryption | default dict) }}
{{- if and .Values.encryption.secretName $configured.key }}
{{- fail "encryption.secretName and config.encryption.key both set the encryption key: keep one" }}
{{- end }}
{{- if and .Values.encryption.previousSecretName (eq .Values.encryption.previousSecretName (include "ella-smdpp.encryptionSecret" .)) }}
{{- fail "encryption.previousSecretName must name another Secret than the encryption key's" }}
{{- end }}
{{- if and .Values.encryption.previousSecretName $configured.previous_key }}
{{- fail "encryption.previousSecretName and config.encryption.previous_key both set the previous encryption key: keep one" }}
{{- end }}
{{- if and .Values.smdp.address (not .Values.smdp.ci.secretName) }}
{{- fail "smdp.address needs smdp.ci.secretName" }}
{{- end }}
{{- if and .Values.smdp.address (not .Values.smdp.ci.certificates) }}
{{- fail "smdp.address needs at least one key in smdp.ci.certificates" }}
{{- end }}
{{- if .Values.es9plus.enabled }}
{{- if not .Values.smdp.address }}
{{- fail "es9plus.enabled needs smdp.address" }}
{{- end }}
{{- if not .Values.signing.dpauth.secretName }}
{{- fail "es9plus.enabled needs signing.dpauth.secretName" }}
{{- end }}
{{- if not .Values.signing.dppb.secretName }}
{{- fail "es9plus.enabled needs signing.dppb.secretName" }}
{{- end }}
{{- if not .Values.es9plus.tls.secretName }}
{{- fail "es9plus.enabled needs es9plus.tls.secretName" }}
{{- end }}
{{- end }}
{{- if .Values.es2plus.enabled }}
{{- if not .Values.es9plus.enabled }}
{{- fail "es2plus.enabled needs es9plus.enabled" }}
{{- end }}
{{- if not .Values.es2plus.tls.secretName }}
{{- fail "es2plus.enabled needs es2plus.tls.secretName" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "ella-smdpp.config" -}}
{{- $base := dict
  "db" (dict "path" "/data/esim.db")
  "api" (dict "address" "0.0.0.0" "port" 5040)
}}
{{- $encryption := dict }}
{{- if include "ella-smdpp.encryptionSecret" . }}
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
{{- if .Values.smdp.address }}
{{- $ci := list }}
{{- range .Values.smdp.ci.certificates }}
{{- $ci = append $ci (printf "/secrets/ci/%s" .) }}
{{- end }}
{{- $smdp := dict "address" .Values.smdp.address "ci_certificates" $ci }}
{{- if .Values.smdp.ci.crlFiles }}
{{- $crls := list }}
{{- range .Values.smdp.ci.crlFiles }}
{{- $crls = append $crls (printf "/secrets/ci/%s" .) }}
{{- end }}
{{- $_ := set $smdp "crl_files" $crls }}
{{- end }}
{{- $_ := set $base "smdp" $smdp }}
{{- end }}
{{- if .Values.es9plus.enabled }}
{{- $_ := set $base "signing" (dict
  "dpauth" (dict "type" "file" "file" (dict "path" "/tls/dpauth/tls.key") "certificate" "/tls/dpauth/tls.crt")
  "dppb" (dict "type" "file" "file" (dict "path" "/tls/dppb/tls.key") "certificate" "/tls/dppb/tls.crt")
) }}
{{- $_ := set $base "es9plus" (dict "address" "0.0.0.0" "port" 5043 "tls" (dict "cert" "/tls/es9plus/tls.crt" "key" "/tls/es9plus/tls.key")) }}
{{- end }}
{{- if .Values.es2plus.enabled }}
{{- $_ := set $base "es2plus" (dict "address" "0.0.0.0" "port" 5041 "tls" (dict "cert" "/tls/es2plus/tls.crt" "key" "/tls/es2plus/tls.key")) }}
{{- end }}
{{- toYaml (mustMergeOverwrite $base (deepCopy .Values.config)) }}
{{- end }}

{{- define "ella-smdpp.apiScheme" -}}
{{- if .Values.api.tls.secretName }}HTTPS{{ else }}HTTP{{ end }}
{{- end }}
