{{- define "server.name" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "server.selector" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "server.labels" -}}
{{ include "server.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}

{{- define "server.image" -}}
{{- $image := .Values.image -}}
{{- $repository := required "image.repository is required: the image isn't published" $image.repository -}}
{{- if $image.digest -}}
{{- printf "%s@%s" $repository $image.digest -}}
{{- else -}}
{{- printf "%s:%s" $repository ($image.tag | default .Chart.AppVersion) -}}
{{- end -}}
{{- end -}}

{{- define "server.check" -}}
{{- $values := .Values -}}
{{- /* config/tests.rs compares these names with the settings of the server. */ -}}
{{- $numbers := list "body-timeout" "budget" "connections" "connections-per-address" "header-timeout" "queue" "response-bytes" "shutdown-delay" "shutdown-timeout" "threads" "watch-interval" -}}
{{- $others := list "allowed-host" "audit-attribute" "audit-include" "audit-log" "authzen" "authzen-identifier" "authzen-obligations" "combine" "current-time" "log-format" "log-level" "log-policy-errors" "policy" "policy-limits" "reference" "request-limits" -}}
{{- range list "admin-listen" "audit-config" "client-ca" "config" "health-check" "insecure-admin-listen" "insecure-listen" "listen" "policies" "tls-cert" "tls-key" "tokens" -}}
{{- if hasKey $values.settings . -}}
{{- fail (printf "settings can't have %s: the chart sets it from other values" .) -}}
{{- end -}}
{{- end -}}
{{- range $name, $value := $values.settings -}}
{{- if not (or (has $name $numbers) (has $name $others)) -}}
{{- fail (printf "settings can't have %s: the server has no such setting, or it's for a Unix socket" $name) -}}
{{- end -}}
{{- if eq (toString $value) "" -}}
{{- fail (printf "settings.%s is empty: leave it out for its default" $name) -}}
{{- end -}}
{{- if and (has $name $numbers) (kindIs "string" $value) (not (regexMatch "^[0-9]+$" $value)) -}}
{{- fail (printf "settings.%s must be a whole number" $name) -}}
{{- end -}}
{{- end -}}
{{- if and $values.autoscaling.enabled (gt (int64 $values.autoscaling.minReplicas) (int64 $values.autoscaling.maxReplicas)) -}}
{{- fail "autoscaling.minReplicas is more than autoscaling.maxReplicas" -}}
{{- end -}}
{{- if and (hasKey $values.podDisruptionBudget "minAvailable") (hasKey $values.podDisruptionBudget "maxUnavailable") -}}
{{- fail "podDisruptionBudget can't have both: with minAvailable, set maxUnavailable to null" -}}
{{- end -}}
{{- include "server.checkAudit" . -}}
{{- if and $values.policies.configMap $values.policies.volume -}}
{{- fail "set policies.configMap or policies.volume, not both" -}}
{{- end -}}
{{- if not (or $values.policies.configMap $values.policies.volume) -}}
{{- fail "policies.configMap or policies.volume is required" -}}
{{- end -}}
{{- if and $values.policies.referencesConfigMap (not $values.policies.configMap) -}}
{{- fail "policies.referencesConfigMap needs policies.configMap: with policies.volume, the volume has the folder references" -}}
{{- end -}}
{{- if not $values.tls.secret -}}
{{- if or $values.tokens.secret $values.tls.clientCASecret -}}
{{- fail "tokens.secret and tls.clientCASecret need tls.secret" -}}
{{- end -}}
{{- if not $values.insecure -}}
{{- fail "tls.secret is required, or insecure: true to start without TLS" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "server.checkAudit" -}}
{{- $audit := .Values.audit -}}
{{- if $audit.config -}}
{{- range list "audit-attribute" "audit-include" "audit-log" -}}
{{- if hasKey $.Values.settings . -}}
{{- fail (printf "settings can't have %s with audit.config, which has all of the audit log" .) -}}
{{- end -}}
{{- end -}}
{{- else if or $audit.secret $audit.volume -}}
{{- fail "audit.secret and audit.volume need audit.config" -}}
{{- end -}}
{{- if hasKey $audit.volume "persistentVolumeClaim" -}}
{{- fail "audit.volume can't be a persistentVolumeClaim, which the pods would share: use ephemeral with a volumeClaimTemplate" -}}
{{- end -}}
{{- $secrets := list $audit.config.hash_key -}}
{{- range $index, $one := $audit.config.destinations -}}
{{- $name := printf "destination %d of audit.config" (add1 $index) -}}
{{- $secrets = concat $secrets (list $one.token $one.ca $one.cert $one.cert_key) (values ($one.header_files | default dict)) -}}
{{- range pick $one "spool" "refused_records" "path" -}}
{{- if or (not (hasPrefix "/audit/data/" (toString .))) (contains ".." (toString .)) -}}
{{- fail (printf "%s writes to %v: it must be a path below /audit/data/" $name .) -}}
{{- end -}}
{{- end -}}
{{- if and $one.path (not $audit.volume) -}}
{{- fail (printf "%s writes files, which need audit.volume" $name) -}}
{{- end -}}
{{- $address := lower (toString ($one.url | default $one.address)) -}}
{{- if contains "@" $address -}}
{{- fail (printf "the address of %s has an @: a password there would be in a ConfigMap, so set token or header_files" $name) -}}
{{- end -}}
{{- $isRemote := and (regexMatch "^[a-z]+://" $address) (not (regexMatch "^[a-z]+://(localhost|127[.][0-9.]+|[[]::1[]])([:/?#]|$)" $address)) -}}
{{- if and $isRemote $.Values.networkPolicy.enabled (not $.Values.networkPolicy.egress) -}}
{{- fail (printf "%s is another machine, which networkPolicy.egress doesn't allow" $name) -}}
{{- end -}}
{{- end -}}
{{- range $secrets -}}
{{- if and . (not (hasPrefix "/" (toString .))) -}}
{{- fail "token, header_files, hash_key, ca, cert, and cert_key in audit.config must be names of files, such as /audit/secrets/token: never write a credential there" -}}
{{- end -}}
{{- if and (hasPrefix "/audit/secrets/" (toString .)) (not $audit.secret) -}}
{{- fail (printf "%v in audit.config needs audit.secret" .) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /* The bytes for the spools and refused records, with what the server needs beside spool_bytes. */ -}}
{{- define "server.auditBytes" -}}
{{- $bytes := 0 -}}
{{- range .Values.audit.config.destinations -}}
{{- if .spool -}}
{{- $bytes = add $bytes (int64 (.spool_bytes | default 268435456)) 4194304 -}}
{{- end -}}
{{- if .refused_records -}}
{{- $bytes = add $bytes (int64 (.refused_bytes | default 104857600)) -}}
{{- end -}}
{{- end -}}
{{- div (mul $bytes 9) 8 -}}
{{- end -}}
