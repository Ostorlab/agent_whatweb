Plugin.define do
  name "OpenL Studio"
  authors [
    "Ostorlab",
  ]
  version "0.1"
  description "Identifies OpenL Studio, the web IDE for the OpenL Tablets rules engine, from the landing title and the OpenL Tablets product marker shared by its JSF and single-page deployments."
  website "https://openl-tablets.org"

  matches [
    {
      :search => "body",
      :regexp => /(?:<title[^>]*>\s*OpenL\s+Studio\s*<\/title>[\s\S]*?OpenL[\s-]+Tablets|OpenL[\s-]+Tablets[\s\S]*?<title[^>]*>\s*OpenL\s+Studio\s*<\/title>)/i,
      :name => "OpenL Studio landing",
    },
  ]
end
