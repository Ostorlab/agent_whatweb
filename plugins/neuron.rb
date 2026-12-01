Plugin.define do
  name "Neuron"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies EMQX Neuron, the industrial IoT protocol gateway, from its web dashboard landing document. The exact 'Neuron' title, the /web/favicon.ico icon and the Vue app bundle under /web/js/app. are shipped by the official dashboard build; the landing carries no release, so version extraction is a gap and the companion CVE rule reads /api/v2/version itself when the deployment disables authentication."
  website "https://github.com/emqx/neuron"

  matches [
    {
      :search => "body",
      :regexp => /\A(?=.*<title[^>]*>\s*Neuron\s*<\/title>)(?=.*\/web\/favicon\.ico)(?=.*\/web\/js\/app\.[A-Za-z0-9._-]+\.js)/mi,
      :name => "Neuron dashboard title and web assets",
    },
  ]
end
