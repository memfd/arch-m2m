# Preparing the GitHub Wiki

[Русский](WIKI-PUBLISHING-ru.md)

Edit both language versions under `docs/wiki/` in the project checkout. `Home.md` opens the English Wiki and links to `Home-ru.md`. Keep page names unique and use relative Markdown links to sibling pages and to files in `assets/`. This lets contributors read and review the pages directly in a source checkout.

A GitHub Wiki has its own Git repository and uses page names without the Markdown extension in page URLs. From the project root, stage a copy for the intended repository. Replace `OWNER/REPOSITORY` with the public project name and choose a fresh output directory.

```sh
python3 scripts/stage_wiki.py --repository OWNER/REPOSITORY build/wiki
```

The command works offline. It converts local page and image links to GitHub Wiki and raw asset URLs for that project, and copies the artwork into `build/wiki/assets/`. Check both Home pages, the language links and the asset list in the staged output.

To publish, enable the Wiki in the repository settings and create the first page on GitHub. Clone the Git URL shown on the Wiki page into **another directory**. Copy the contents of `build/wiki/` into the root of that clone. Review `git status` and the diff, including obsolete pages and artwork from any previous publication. Commit the intended changes and push the Wiki's default branch. Updating the main source repository alone does not update the published Wiki. [GitHub documentation on managing Wiki pages](https://docs.github.com/en/communities/documenting-your-project-with-wikis/adding-or-editing-wiki-pages) · [Page links and images](https://docs.github.com/en/communities/documenting-your-project-with-wikis/editing-wiki-content)

## Updating a diagram

Edit the Graphviz source beside the PNG and regenerate it from the source checkout. These figures use the DejaVu Sans font. Review the rendered labels and update the alternative text in both languages when a relationship changes.

```sh
cd docs/wiki/assets
dot -Tpng:cairo -Gdpi=110 pane-terminal.dot -o pane-terminal.png
dot -Tpng:cairo -Gdpi=102 portable-restore.dot -o portable-restore.png
```
