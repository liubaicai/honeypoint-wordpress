# wordpress-static

![License](https://img.shields.io/badge/license-GPL--2.0--or--later-2ea44f)
![Static Site](https://img.shields.io/badge/site-static-1f6feb)
![HTML5](https://img.shields.io/badge/HTML5-E34F26?logo=html5&logoColor=white)
![CSS3](https://img.shields.io/badge/CSS3-1572B6?logo=css3&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-ES2015%2B-F7DF1E?logo=javascript&logoColor=111111)

一个以 Flavor Studio 为主题的 WordPress 纯静态仿真项目，使用 HTML、CSS 和少量原生 JavaScript 还原了前台站点、博客内容、登录页以及较完整的 wp-admin 后台界面。

这个仓库不依赖 PHP、MySQL 或真实的 WordPress 运行时，适合用于界面演示、静态部署、前端还原、后台原型展示和教学示例。

## Preview

| Frontend | Admin |
| --- | --- |
| ![Frontend preview](docs/screenshots/frontend-home.svg) | ![Admin preview](docs/screenshots/admin-dashboard.svg) |

## Highlights

- 纯静态实现，可直接部署到 GitHub Pages、Netlify 等静态托管平台
- 包含首页、关于、服务、作品集、博客、联系、隐私政策、404 等常见页面
- 提供博客列表页和多篇文章详情页
- 提供 wp-login 登录页静态仿真
- 提供包含 Dashboard、Posts、Pages、Media、Themes、Plugins、Users、Tools、Settings 等模块的 wp-admin 静态后台
- 目录结构尽量贴近 WordPress 实际资源路径，便于演示和二次扩展
- 后台包含少量原生 JavaScript，用于模拟菜单折叠、下拉等基础交互

## Project Structure

```text
.
├─ index.html
├─ about.html
├─ blog.html
├─ contact.html
├─ portfolio.html
├─ services.html
├─ 404.html
├─ assets/
│  ├─ css/
│  ├─ wp-admin/
│  ├─ wp-content/
│  └─ wp-includes/
├─ blog/
│  └─ *.html
├─ docs/
│  └─ screenshots/
├─ wp-admin/
│  ├─ admin-interactions.js
│  └─ *.html
└─ wp-login/
   └─ index.html
```

## Main Routes

### Frontend

- /index.html
- /about.html
- /services.html
- /portfolio.html
- /blog.html
- /contact.html
- /privacy-policy.html
- /sample-page.html
- /404.html

### Blog Articles

文章位于 blog/ 目录，目前包含以下静态页面：

- /blog/core-web-vitals.html
- /blog/designing-for-accessibility.html
- /blog/modern-brand-identity.html
- /blog/sustainable-architecture.html
- /blog/typography-trends.html

### Admin Simulation

- /wp-login/
- /wp-admin/
- /wp-admin/posts.html
- /wp-admin/pages.html
- /wp-admin/media.html
- /wp-admin/comments.html
- /wp-admin/themes.html
- /wp-admin/plugins.html
- /wp-admin/users.html
- /wp-admin/settings.html

## Tech Stack

- HTML5
- CSS3
- Vanilla JavaScript
- WordPress-like static asset structure
- Frontend theme styles in assets/css/style.css
- Admin styles and assets under assets/wp-admin, assets/wp-includes and assets/wp-content/themes/twentytwentyfour

## Local Development

这是一个纯静态项目，不需要构建步骤。使用任意静态文件服务器即可本地预览。

### Option 1: Python

```bash
python -m http.server 8080
```

打开以下地址：

- http://localhost:8080/
- http://localhost:8080/wp-admin/
- http://localhost:8080/wp-login/

### Option 2: VS Code Live Server

直接在 VS Code 中通过 Live Server 或类似扩展启动当前目录即可。

## Deployment

### GitHub Pages

这个项目使用相对路径组织资源，部署到 GitHub Pages 的仓库根目录或项目子路径都可以正常访问。

1. 将仓库推送到 GitHub。
2. 打开仓库的 Settings -> Pages。
3. 在 Build and deployment 中选择 Deploy from a branch。
4. 选择主分支，例如 main，并将目录设置为 /(root)。
5. 保存后等待 GitHub Pages 发布完成。

发布后通常可以通过以下地址访问：

- 用户主页站点：https://<username>.github.io/
- 项目站点：https://<username>.github.io/<repo-name>/

### Netlify

Netlify 不需要构建命令，直接把仓库根目录作为发布目录即可。

1. 在 Netlify 中选择 Add new site -> Import an existing project。
2. 连接 GitHub 仓库。
3. Build command 留空。
4. Publish directory 设置为 .
5. 点击 Deploy。

如果使用拖拽部署，也可以直接把整个仓库目录上传到 Netlify。

## Use Cases

- WordPress 后台界面原型展示
- 无后端依赖的静态演示站
- 前端切图与样式还原练习
- UI 参考与交互讲解
- 离线演示或课程材料

## Limitations

- 不是可安装或可运行的真实 WordPress 程序
- 所有页面均为静态 HTML，不包含真实的数据持久化逻辑
- 后台表单、菜单和按钮主要用于界面与交互模拟
- JavaScript 仅覆盖少量演示交互，不会产生真实保存结果

## Contributing

欢迎补充页面、完善样式、修复静态交互或改进文档。

提交贡献前建议先阅读 CONTRIBUTING.md。

## License

本项目采用 GNU GPL v2 或更高版本许可，详见 LICENSE。

如果仓库中包含来自 WordPress 核心或默认主题的衍生资源，请在再分发或二次修改时一并遵守其上游许可要求。