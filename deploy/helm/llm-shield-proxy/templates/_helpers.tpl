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
Port the proxy listens on in the container: a PORT value in extraEnv, else service.httpPort.
Below 1024 it is 8000, the image's default: the pod's user may not be able to open such a
port. The Service still answers on service.httpPort.
*/}}
{{- define "llm-shield-proxy.containerPort" -}}
{{- $port := int .Values.service.httpPort }}
{{- if lt $port 1024 }}
{{- $port = 8000 }}
{{- end }}
{{- range .Values.extraEnv }}
{{- if and (eq (toString .name) "PORT") .value }}
{{- $port = int .value }}
{{- end }}
{{- end }}
{{- $port }}
{{- end }}

{{/*
Name of the Secret the External Secrets Operator writes.
*/}}
{{- define "llm-shield-proxy.externalSecretTarget" -}}
{{- default (printf "%s-keys" (include "llm-shield-proxy.fullname" .)) .Values.externalSecret.targetName }}
{{- end }}

{{/*
ServiceAccount annotations: serviceAccount.annotations plus the IRSA role from aws.roleArn.
*/}}
{{- define "llm-shield-proxy.serviceAccountAnnotations" -}}
{{- $annotations := deepCopy (default dict .Values.serviceAccount.annotations) }}
{{- with .Values.aws.roleArn }}
{{- $_ := set $annotations "eks.amazonaws.com/role-arn" . }}
{{- end }}
{{- if $annotations }}
{{- toYaml $annotations }}
{{- end }}
{{- end }}

{{/*
Checks on the AWS settings. Renders nothing; fails the render with the reason.
*/}}
{{- define "llm-shield-proxy.validateAws" -}}
{{- $aws := .Values.aws }}
{{- if not (has $aws.bedrockAuth (list "api_key" "sigv4")) }}
{{- fail (printf "aws.bedrockAuth must be \"api_key\" or \"sigv4\", not %q." (toString $aws.bedrockAuth)) }}
{{- end }}
{{- range .Values.extraEnv }}
{{- if eq (toString .name) "BEDROCK_AUTH" }}
{{- fail "Set BEDROCK_AUTH with aws.bedrockAuth, not in extraEnv." }}
{{- end }}
{{- if and $aws.region (eq (toString .name) "AWS_REGION") }}
{{- fail "AWS_REGION is set by both aws.region and extraEnv; keep one." }}
{{- end }}
{{- end }}
{{- with $aws.roleArn }}
{{- if not (regexMatch "^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+$" .) }}
{{- fail (printf "aws.roleArn must be an IAM role ARN (arn:aws:iam::<account>:role/<name>), not %q." .) }}
{{- end }}
{{- if not $.Values.serviceAccount.create }}
{{- fail "aws.roleArn annotates the chart's ServiceAccount, but serviceAccount.create is false. Annotate your own ServiceAccount with eks.amazonaws.com/role-arn and leave aws.roleArn empty." }}
{{- end }}
{{- $existing := get (default dict $.Values.serviceAccount.annotations) "eks.amazonaws.com/role-arn" }}
{{- if and $existing (ne (toString $existing) .) }}
{{- fail "serviceAccount.annotations and aws.roleArn name different IRSA roles; keep one." }}
{{- end }}
{{- end }}
{{- end }}
