Plugin.define do
  name "Rejetto HTTP File Server"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Rejetto HTTP File Server (HFS) is a self-hosted web file server. HFS 3.x answers with a 'Server: HFS <version> <build>' header on every response, which identifies the product and the release. The upstream HttpFileServer plugin names the legacy product and captures the build timestamp inside the version, so this plugin supplies the canonical name and a clean release for component matching."
  website "https://github.com/rejetto/hfs"

  matches [
    {
      :search => "headers[server]",
      :regexp => /^HFS(?:\/|\s)\d/i,
      :name => "HFS server header",
    },
    {
      :search => "headers[server]",
      :version => /^HFS\s+(\d+\.\d+\.\d+)/,
    },
  ]
end
