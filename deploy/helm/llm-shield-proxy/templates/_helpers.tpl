{{/*
Expand the name of the chart.
*/}}
{{- define "llm-shield-proxy.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "llm-shield-proxy.fullname" -}}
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

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "llm-shield-proxy.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Selector labels. These identify the workload and must stay stable: a
Deployment's selector is immutable after creation.
*/}}
{{- define "llm-shield-proxy.selectorLabels" -}}
app.kubernetes.io/name: {{ include "llm-shield-proxy.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Common labels applied to chart resources. prometheus-rule.yaml includes this;
it was previously undefined, which made `helm template
--set prometheus.prometheusRule.enabled=true` fail outright.
*/}}
{{- define "llm-shield-proxy.labels" -}}
helm.sh/chart: {{ include "llm-shield-proxy.chart" . }}
{{ include "llm-shield-proxy.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
ServiceAccount name.
*/}}
{{- define "llm-shield-proxy.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "llm-shield-proxy.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Container image. A digest wins over a tag; an empty tag falls back to the release tag
for appVersion. Release images are tagged vX.Y.Z, so 1.12.0 becomes v1.12.0.
*/}}
{{- define "llm-shield-proxy.image" -}}
{{- if .Values.image.digest }}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest }}
{{- else }}
{{- printf "%s:%s" .Values.image.repository (default (printf "v%s" .Chart.AppVersion) .Values.image.tag) }}
{{- end }}
{{- end }}

{{/*
Name of the Secret the External Secrets Operator writes.
*/}}
{{- define "llm-shield-proxy.externalSecretTarget" -}}
{{- default (printf "%s-keys" (include "llm-shield-proxy.fullname" .)) .Values.externalSecret.targetName }}
{{- end }}
