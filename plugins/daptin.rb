Plugin.define do
  name "Daptin"
  authors [
    "Ostorlab",
  ]
  version "0.2"
  description "Identifies Daptin, an open-source headless CMS and JSON:API platform. The landing document is the Shadcn admin dashboard and advertises the project URL; the release is not present in it."
  website "https://github.com/daptin/daptin"

  matches [
    {
      :search => "body",
      # Both the admin title and the project URL must be present. A page that
      # only reuses the generic dashboard title is not the product.
      :regexp => /<title[^>]*>\s*Daptin Admin\s*<\/title>[\s\S]{0,16384}?github\.com\/daptin\/daptin/i,
      :name => "Daptin admin title and project URL",
    },
  ]
end
