
->> {{ fg "cyan" }}{{ .Packet.Route }}:{{ reset -}}
    {{ bold }} {{ fg "green" }}{{ .Type }}{{ reset -}}
    {{ if .Region }}{{ faint }} scope={{ reset }}{{ .Region.Name }}{{ else }}{{ if ne .Packet.Scope.IsZero true }} {{ faint }}scope={{ reset }}0x{{ .Packet.Scope.String }}{{ end }}{{ end -}}
    {{ faint }} SNR={{ reset }}{{ ink .SNR }}{{ printf "%.2f" .SNR }}{{ reset -}}
    {{ faint }} RSSI={{ reset }}{{ .RSSI -}}
    {{ faint }} v{{ .Packet.Version }} @ {{ reset -}}
    {{ .At.Format "15:04:05" -}}
    {{ if eq .Packet.Decrypted nil }}{{ fg "yellow" }} (encrypted){{ reset }}{{ end }}
    {{ faint }}Path ({{ .Packet.Hash }}-byte):{{ reset }} {{ range $i, $hop := .Packet.Hops }}{{ if $i }} -> {{ end }}{{ bold }}0x{{ $hop }}{{ reset }}{{ end }}
{{ if eq .Type "ack" }}
    {{ faint }}Checksum:{{ reset }} {{ bold }}0x{{ .Packet.Payload.Checksum | hex }}{{ reset }}
{{ else if eq .Type "advert" }}
    {{ bold }}{{ .Packet.Payload.AppData.Type | title }}:{{ reset -}}
    {{ if .Packet.Payload.AppData.Name }} {{ italic }}{{ fg "yellow" }}"{{ .Packet.Payload.AppData.Name}}"{{ reset }}{{ end -}}
    {{ faint }} @{{ reset }} {{ .Packet.Payload.Timestamp.Format "2006-01-02T15:04:05Z07:00" }} {{ faint }}(drift {{ printf "%.4f" (until .Packet.Payload.Timestamp).Seconds }}s){{ reset }}
    {{ faint }}Public Key:{{ reset }} {{ .Packet.Payload.PublicKey }} {{ if .Packet.Payload.Verified }}{{ fg "green" }}(verified){{ else }}{{ fg "red" }}(unverified){{ end }}{{ reset }}
{{ if .Packet.Payload.AppData.Latitude }}    {{ faint }}Location:{{ reset }} {{ printf "%f.5" .Packet.Payload.AppData.Latitude }} / {{ printf "%f.5" .Packet.Payload.AppData.Longitude }}
{{ end -}}
{{ else if eq .Type "anon_request" }}
    {{ faint }}Message:{{ reset }} 0x{{ .Packet.Payload.PublicKey.String }} -> {{ bold }}0x{{ .Packet.Payload.Dst }}{{ reset }}
    {{ faint }}Encrypted: length={{ reset }}{{ len .Packet.Payload.Data }} {{ faint }}mac={{ reset }}0x{{ .Packet.Payload.MAC.String }}
{{ dump 8 .Packet.Payload.Data -}}
{{ else if eq .Type "request" "response" "path" }}{{ if .Packet.Decrypted }}
    {{ faint }}Message:{{ reset }} {{ italic }}{{ fg "yellow" }}"{{ .Src.Name }}{{ reset }} {{ bold }}0x{{ .Packet.Hop }}{{ reset }} -> {{ italic }}{{ fg "yellow" }}"{{ .Dst.Name }}{{ reset }} {{ bold }}0x{{ .Dst.Hop }}){{ reset }}
    {{- faint }} @ {{ .Packet.Decrypted.Timestamp.Format "15:04:05" }}{{ reset }}
    {{ faint }}Data: {{ faint }}length={{ reset }}{{ len .Packet.Decrypted.Data }}
{{ dump 8 .Packet.Decrypted.Data -}}
{{ else }}
    {{ faint }}Message:{{ reset }} {{ bold }}0x{{ .Packet.Payload.Src | hex }}{{ reset }} -> {{ bold }}0x{{ .Packet.Payload.Dst | hex }}{{ reset }}
    {{ faint }}Encrypted: length={{ reset }}{{ len .Packet.Payload.Data }} {{ faint }}mac={{ reset }}0x{{ .Packet.Payload.MAC.String }}
{{ dump 8 .Packet.Payload.Data -}}
{{ end -}}
{{ else if eq .Type "group_data" }}{{ if .Packet.Decrypted }}
    {{ faint }}Channel:{{ reset }} {{ bold }}{{ .Channel.Name }}{{ reset }} 0x{{ .Channel.Hash | hex }} {{ faint }}@ {{ .Packet.Decrypted.Timestamp.Format "15:04:05" }}{{ reset }}
    {{ faint }}Data: {{ faint }}type={{ reset }}{{ .Packet.Decrypted.Type }} {{ faint }}length={{ reset }}{{ len .Packet.Decrypted.Data }}
{{ dump 8 .Packet.Decrypted.Data -}}
{{ else }}
    {{ faint }}Message:{{ reset }} -> {{ bold }}0x{{ .Packet.Payload.Channel | hex }}{{ reset }}
    {{ faint }}Encrypted: length={{ reset }}{{ len .Packet.Payload.Data }} {{ faint }}mac={{ reset }}0x{{ .Packet.Payload.MAC.String }}
{{ dump 8 .Packet.Payload.Data -}}
{{ end -}}
{{ else if eq .Type "group_message" }}{{ if .Packet.Decrypted }}
    {{ faint }}Channel:{{ reset }} {{ bold }}{{ .Channel.Name }}{{ reset }} 0x{{ .Channel.Hash | hex }} {{ faint }}@ {{ .Packet.Decrypted.Timestamp.Format "15:04:05" }}{{ reset }}
    {{ faint }}Message:{{ reset }} {{ italic }}{{ fg "yellow" }}"{{ .Packet.Decrypted.Content }}"{{ reset }}
{{ else }}
    {{ faint }}Message:{{ reset }} -> {{ bold }}0x{{ .Packet.Payload.Channel | hex }}{{ reset }}
    {{ faint }}Encrypted: length={{ reset }}{{ len .Packet.Payload.Data }} {{ faint }}mac={{ reset }}0x{{ .Packet.Payload.MAC.String }}
{{ dump 8 .Packet.Payload.Data -}}
{{ end -}}
{{ else if eq .Type "message" }}{{ if .Packet.Decrypted }}
    {{ faint }}Message:{{ reset }} {{ italic }}{{ fg "yellow" }}"{{ .Src.Name }}{{ reset }} (0x{{ .Src.Hop }}) -> {{ italic }}{{ fg "yellow" }}"{{ .Dst.Name }}{{ reset }} (0x{{ .Dst.Hop }})
    {{- faint }} @ {{ .Packet.Decrypted.Timestamp.Format "15:04:05" }}{{ reset }}
    {{ faint }}Message: type={{ reset }}{{ .Packet.Decrypted.Type }} {{ italic }}{{ fg "yellow" }}"{{ .Packet.Decrypted.Content }}"{{ reset }} {{ faint }}(attempt {{ .Packet.Decrypted.Attempt }}){{ reset }}
{{ else }}
    {{ faint }}Message:{{ reset }} {{ bold }}0x{{ .Packet.Payload.Src | hex }} -> 0x{{ .Packet.Payload.Dst | hex }}{{ reset }}
    {{ faint }}Encrypted: length={{ reset }}{{ len .Packet.Payload.Data }} {{ faint }}mac={{ reset }}0x{{ .Packet.Payload.MAC.String }}
{{ dump 8 .Packet.Payload.Data -}}
{{ end -}}
{{ end -}}
