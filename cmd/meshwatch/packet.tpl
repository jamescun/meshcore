
->> {{ fg "cyan" }}{{ .Packet.Route }}:{{ reset }} {{ bold }}{{ fg "green" }}{{ .Type }}{{ reset }}{{ if .Region }} {{ faint }}scope={{ reset }}{{ .Region.Name }}{{ else }}{{ if ne .Packet.Scope.IsZero true }} {{ faint }}scope={{ reset }}0x{{ .Packet.Scope.String }}{{ end }}{{ end }} {{ faint }}SNR={{ reset }}{{ ink .SNR }}{{ printf "%.2f" .SNR }}{{ reset }} {{ faint }}RSSI={{ reset }}{{ .RSSI }} {{ faint }}v{{ .Packet.Version }} @{{ reset }} {{ .At.Format "15:04:05" }}{{ if .Packet.Payload.Encrypted }}{{ fg "yellow" }} (encrypted){{ reset }}{{ end }}
    {{ faint }}Path ({{ .Packet.Hash }}-byte):{{ reset }} {{ range $i, $hop := .Packet.Hops }}{{ if $i }} -> {{ end }}{{ bold }}0x{{ $hop }}{{ reset }}{{ end }}
{{ if eq .Type "ack" }}
    {{ faint }}Checksum:{{ reset }} {{ bold }}0x{{ .Packet.Payload.Checksum | hex }}{{ reset }}
{{ else if eq .Type "advert" }}
    {{ bold }}{{ .Packet.Payload.AppData.Type | title }}:{{ reset }}{{ if .Packet.Payload.AppData.Name }} {{ italic }}{{ fg "yellow" }}"{{ .Packet.Payload.AppData.Name}}"{{ reset }}{{ end }} {{ faint }}@{{ reset }} {{ .Packet.Payload.Timestamp.Format "2006-01-02T15:04:05Z07:00" }} {{ faint }}(drift {{ .Packet.Payload.Timestamp | until }}){{ reset }}
    {{ faint }}Public Key:{{ reset }} {{ .Packet.Payload.PublicKey }} {{ if .Packet.Payload.Verified }}{{ fg "green" }}(verified){{ else }}{{ fg "red" }}(unverified){{ end }}{{ reset }}
{{ if .Packet.Payload.AppData.Latitude }}    {{ faint }}Location:{{ reset }} {{ printf "%f.5" .Packet.Payload.AppData.Latitude }} / {{ printf "%f.5" .Packet.Payload.AppData.Longitude }}
{{ end -}}
{{ else if eq .Type "anon_request" }}
    {{ faint }}Message:{{ reset }} 0x{{ .Packet.Payload.PublicKey.String }} -> {{ bold }}0x{{ .Packet.Payload.Dst }}{{ reset }}
    {{ faint }}Encrypted: length={{ reset }}{{ len .Packet.Payload.Data }} {{ faint }}mac={{ reset }}0x{{ .Packet.Payload.MAC.String }}
{{ dump 8 .Packet.Payload.Data -}}
{{ else if eq .Type "request" "response" "path" "message" }}
    {{ faint }}Message:{{ reset }} {{ bold }}0x{{ .Packet.Payload.Src | hex }} -> 0x{{ .Packet.Payload.Dst | hex }}{{ reset }}
    {{ faint }}Encrypted: length={{ reset }}{{ len .Packet.Payload.Data }} {{ faint }}mac={{ reset }}0x{{ .Packet.Payload.MAC.String }}
{{ dump 8 .Packet.Payload.Data -}}
{{ else if eq .Type "group_data" }}
    {{ faint }}Message:{{ reset }} -> {{ bold }}0x{{ .Packet.Payload.Channel | hex }}{{ reset }}
    {{ faint }}Encrypted: length={{ reset }}{{ len .Packet.Payload.Data }} {{ faint }}mac={{ reset }}0x{{ .Packet.Payload.MAC.String }}
{{ dump 8 .Packet.Payload.Data -}}
{{ else if eq .Type "group_message" }}{{ if .Packet.Payload.Encrypted }}
    {{ faint }}Message:{{ reset }} -> {{ bold }}0x{{ .Packet.Payload.Channel | hex }}{{ reset }}
    {{ faint }}Encrypted: length={{ reset }}{{ len .Packet.Payload.Data }} {{ faint }}mac={{ reset }}0x{{ .Packet.Payload.MAC.String }}
{{ dump 8 .Packet.Payload.Data -}}
{{ else }}
    {{ faint }}Channel:{{ reset }} {{ bold }}{{ .Channel.Name }}{{ reset }} 0x{{ .Channel.Hash | hex }} {{ faint }}@ {{ .Packet.Payload.Timestamp.Format "15:04:05" }}{{ reset }}
    {{ faint }}Message:{{ reset }} {{ italic }}{{ fg "yellow" }}"{{ .Packet.Payload.Content }}"{{ reset }}
{{ end -}}
{{ end -}}
