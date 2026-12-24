{{- define "certmesh.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{/* Kubernetes allows 52 characters, because it appends a time stamp to each job. */}}
{{- define "certmesh.renewName" -}}
{{- include "certmesh.fullname" . | trunc 46 | trimSuffix "-" }}-renew
{{- end -}}

{{- define "certmesh.selector" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "certmesh.labels" -}}
{{ include "certmesh.selector" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "certmesh.serviceAccount" -}}
{{- if .Values.serviceAccount.create -}}
{{- .Values.serviceAccount.name | default (include "certmesh.fullname" .) -}}
{{- else -}}
{{- .Values.serviceAccount.name | default "default" -}}
{{- end -}}
{{- end -}}

{{- define "certmesh.config" -}}
{{- $state := dig "state" "backend" "filesystem" .Values.config -}}
{{- $destinations := dig "output" "destinations" (list "filesystem") .Values.config -}}
{{- if and (or (eq $state "filesystem") (has "filesystem" $destinations)) (not .Values.volumeMounts) -}}
{{- fail "files need a volume: set volumes and volumeMounts for /data, or keep state and certificates in vault or secrets_manager" -}}
{{- end -}}
{{- toYaml .Values.config -}}
{{- end -}}

{{/* The parts shared by the API and the renewal. Call with root, component, args and resources. */}}
{{- define "certmesh.pod" -}}
{{- $root := .root -}}
metadata:
  labels:
    {{- include "certmesh.labels" $root | nindent 4 }}
    app.kubernetes.io/component: {{ .component }}
    {{- with $root.Values.podLabels }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
  annotations:
    checksum/config: {{ include "certmesh.config" $root | sha256sum }}
    {{- with $root.Values.podAnnotations }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
spec:
  serviceAccountName: {{ include "certmesh.serviceAccount" $root }}
  automountServiceAccountToken: {{ $root.Values.automountServiceAccountToken }}
  {{- with $root.Values.imagePullSecrets }}
  imagePullSecrets:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  securityContext:
    runAsNonRoot: true
    runAsUser: 10001
    runAsGroup: 10001
    fsGroup: 10001
    seccompProfile:
      type: RuntimeDefault
  {{- with .restartPolicy }}
  restartPolicy: {{ . }}
  {{- end }}
  {{- with .gracePeriod }}
  terminationGracePeriodSeconds: {{ . }}
  {{- end }}
  {{- if eq .component "api" }}
  topologySpreadConstraints:
    - maxSkew: 1
      topologyKey: kubernetes.io/hostname
      whenUnsatisfiable: ScheduleAnyway
      labelSelector:
        matchLabels:
          {{- include "certmesh.selector" $root | nindent 10 }}
          app.kubernetes.io/component: api
  {{- end }}
  containers:
    - name: certmesh
      {{- with $root.Values.image }}
      image: "{{ .repository }}{{ if .digest }}@{{ .digest }}{{ else }}:{{ .tag | default $root.Chart.AppVersion }}{{ end }}"
      imagePullPolicy: {{ .pullPolicy }}
      {{- end }}
      args:
        {{- toYaml .args | nindent 8 }}
      env:
        - name: CM_CONFIG_FILE
          value: /etc/certmesh/certmesh.yaml
        {{- if eq .component "api" }}
        - name: CM_API_HOST
          value: 0.0.0.0
        {{- end }}
        {{- with $root.Values.env }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
      {{- with $root.Values.existingSecrets }}
      envFrom:
        {{- range . }}
        - secretRef:
            name: {{ . }}
        {{- end }}
      {{- end }}
      {{- if eq .component "api" }}
      ports:
        - name: api
          containerPort: {{ .apiPort }}
        - name: metrics
          containerPort: {{ .metricsPort }}
      # Gives the load balancer time to notice before connections are refused.
      lifecycle:
        preStop:
          sleep:
            seconds: 5
      startupProbe:
        httpGet: {path: /healthz, port: api}
        periodSeconds: 2
        failureThreshold: 30
      livenessProbe:
        httpGet: {path: /healthz, port: api}
        periodSeconds: 10
        timeoutSeconds: 5
      readinessProbe:
        httpGet: {path: /readyz, port: api}
        periodSeconds: 10
        timeoutSeconds: 5
      {{- end }}
      resources:
        {{- toYaml .resources | nindent 8 }}
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      volumeMounts:
        - name: config
          mountPath: /etc/certmesh
          readOnly: true
        {{- with $root.Values.volumeMounts }}
        {{- toYaml . | nindent 8 }}
        {{- end }}
  volumes:
    - name: config
      configMap:
        name: {{ include "certmesh.fullname" $root }}
    {{- with $root.Values.volumes }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
  {{- with $root.Values.nodeSelector }}
  nodeSelector:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with $root.Values.tolerations }}
  tolerations:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  {{- with $root.Values.affinity }}
  affinity:
    {{- toYaml . | nindent 4 }}
  {{- end }}
{{- end -}}
