# vendor —— 生成 graph.html 时内嵌的画图库

`fig.py` 生成 `graph.html` 时把这三个文件原样内嵌进页面，所以生成的 HTML 是自包含的，离线也能打开。

| 文件 | 项目 | 版本 | 许可 | 来源 |
| --- | --- | --- | --- | --- |
| `cytoscape.min.js` | <https://github.com/cytoscape/cytoscape.js> | 3.30.2 | MIT | `https://cdn.jsdelivr.net/npm/cytoscape@3.30.2/dist/cytoscape.min.js` |
| `dagre.min.js` | <https://github.com/dagrejs/dagre> | 0.8.5 | MIT | `https://cdn.jsdelivr.net/npm/dagre@0.8.5/dist/dagre.min.js` |
| `cytoscape-dagre.js` | <https://github.com/cytoscape/cytoscape.js-dagre> | 2.5.0 | MIT | `https://cdn.jsdelivr.net/npm/cytoscape-dagre@2.5.0/cytoscape-dagre.js` |

SHA-256（2026-12-14 从 jsDelivr 和 unpkg 各下载一份，逐字节一致）：

```text
83e8c54a6bec655bfd81df07df605649c268af69aeca67a5ea2da54ea42dac81  cytoscape.min.js
62eb9787ccfdbdf4148d4d99d31dbf9ee4770eafee81e637d759b52aac22cd51  dagre.min.js
bf70fe402991dcbff33e05a7e4a5271c78020bb75e85d1c80ab7538e4157112e  cytoscape-dagre.js
```

不要手工修改这三个文件。
