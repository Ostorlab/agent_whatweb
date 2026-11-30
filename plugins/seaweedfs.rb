Plugin.define do
  name "SeaweedFS"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies SeaweedFS, the open-source distributed storage system, from its Filer landing document and Server header. The Filer landing carries the release (for example 'SeaweedFS 30GB 4.45'), so the plugin extracts it for vulnerable-component matching."
  website "https://github.com/seaweedfs/seaweedfs"

  matches [
    {
      :search => "headers[server]",
      :regexp => /SeaweedFS/i,
      :version => /SeaweedFS(?: Filer)?\s+(?:[^\s]+\s+)?(\d+(?:\.\d+){1,2})\b/i,
      :name => "SeaweedFS Server header release",
    },
    {
      :search => "body",
      :regexp => /<title[^>]*>\s*SeaweedFS Filer\b/i,
      :version => /<title[^>]*>\s*SeaweedFS Filer\s+(?:[^\s]+\s+)?(\d+(?:\.\d+){1,2})\b/i,
      :name => "SeaweedFS Filer title",
    },
  ]
end
