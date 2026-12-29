(() => {
	const dataEl = document.getElementById("open-data");
	if (!dataEl || typeof Chart === "undefined") return;

	let ranges;
	try {
		ranges = JSON.parse(dataEl.textContent || "{}");
	} catch {
		return;
	}
	if (!ranges || typeof ranges !== "object" || !ranges["30d"]?.points?.length) return;

	const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");
	const fontFamily = '-apple-system, BlinkMacSystemFont, "PingFang TC", "Noto Sans TC", system-ui, sans-serif';
	const fmt = (n) => n.toLocaleString("zh-TW");
	const rangeTitles = { "30d": "近 30 天", "3m": "近 3 個月", "1y": "近 1 年", all: "所有時間" };
	const granWord = { day: "當日新增", week: "當週新增", month: "當月新增" };

	let activeKey = "30d";
	let series = ranges[activeKey];
	let theme = palette(darkQuery.matches);

	const hoverGuide = {
		id: "hoverGuide",
		beforeDatasetsDraw(chart, _args, opts) {
			const active = chart.tooltip?.getActiveElements();
			if (!active?.length) return;
			const { ctx, chartArea } = chart;
			const x = active[0].element.x;
			ctx.save();
			if (opts.mode === "band") {
				const slot = (chartArea.right - chartArea.left) / Math.max(1, series.points.length);
				ctx.fillStyle = theme.band;
				ctx.fillRect(x - slot / 2, chartArea.top, slot, chartArea.bottom - chartArea.top);
			} else {
				ctx.strokeStyle = theme.guide;
				ctx.lineWidth = 1;
				ctx.beginPath();
				ctx.moveTo(x, chartArea.top);
				ctx.lineTo(x, chartArea.bottom);
				ctx.stroke();
			}
			ctx.restore();
		},
	};

	const baseTooltip = () => ({
		backgroundColor: theme.tipBg,
		borderColor: theme.tipBorder,
		borderWidth: 1,
		titleColor: theme.tipTitle,
		bodyColor: theme.tipBody,
		footerColor: theme.tipTitle,
		padding: { top: 9, right: 12, bottom: 9, left: 12 },
		cornerRadius: 10,
		displayColors: true,
		boxWidth: 8,
		boxHeight: 8,
		boxPadding: 5,
		titleFont: { family: fontFamily, size: 12, weight: "500" },
		bodyFont: { family: fontFamily, size: 13, weight: "600" },
		footerFont: { family: fontFamily, size: 12, weight: "500" },
		titleMarginBottom: 5,
		footerMarginTop: 6,
	});

	const tickFont = { family: fontFamily, size: 11.5 };

	const usersCanvas = document.getElementById("chart-users");
	const usersChart = usersCanvas && new Chart(usersCanvas, {
		type: "line",
		data: {
			labels: [],
			datasets: [{
				label: "累計帳號",
				data: [],
				borderColor: theme.coral,
				borderWidth: 2.25,
				fill: true,
				backgroundColor: (ctx) => {
					const area = ctx.chart.chartArea;
					if (!area) return "transparent";
					const grad = ctx.chart.ctx.createLinearGradient(0, area.top, 0, area.bottom);
					grad.addColorStop(0, theme.coralFillTop);
					grad.addColorStop(1, "rgba(232, 106, 100, 0)");
					return grad;
				},
				cubicInterpolationMode: "monotone",
				tension: 0.28,
				pointRadius: (ctx) => (ctx.dataIndex === series.points.length - 1 ? 3.5 : 0),
				pointBackgroundColor: theme.coral,
				pointBorderColor: theme.surface,
				pointBorderWidth: 2,
				pointHoverRadius: 5,
				pointHoverBackgroundColor: theme.coral,
				pointHoverBorderColor: theme.surface,
				pointHoverBorderWidth: 2.5,
			}],
		},
		options: {
			responsive: true,
			maintainAspectRatio: false,
			animation: false,
			interaction: { mode: "index", intersect: false },
			layout: { padding: { top: 6, right: 8, bottom: 0, left: 0 } },
			plugins: {
				legend: { display: false },
				hoverGuide: { mode: "line" },
				tooltip: {
					...baseTooltip(),
					displayColors: false,
					callbacks: {
						title: (items) => series.points[items[0].dataIndex].tip,
						label: (item) => `累計帳號：${fmt(item.parsed.y)} 個`,
						afterLabel: (item) => {
							const n = series.points[item.dataIndex].newUsers;
							const prefix = granWord[series.granularity] || "區間新增";
							return n > 0 ? `${prefix}：+${fmt(n)} 個` : `${prefix}：0 個`;
						},
					},
				},
			},
			scales: {
				x: {
					grid: { display: false },
					border: { display: false },
					ticks: {
						color: theme.soft,
						font: tickFont,
						maxTicksLimit: 7,
						maxRotation: 0,
						autoSkipPadding: 18,
						padding: 8,
					},
				},
				y: {
					beginAtZero: true,
					border: { display: false },
					grid: { color: theme.grid },
					ticks: {
						color: theme.soft,
						font: tickFont,
						precision: 0,
						maxTicksLimit: 5,
						padding: 10,
					},
				},
			},
		},
		plugins: [hoverGuide],
	});

	const activityCanvas = document.getElementById("chart-activity");
	const activityChart = activityCanvas && new Chart(activityCanvas, {
		type: "bar",
		data: {
			labels: [],
			datasets: [
				{
					label: "貼文",
					data: [],
					backgroundColor: theme.coral,
					hoverBackgroundColor: theme.coralHover,
					borderRadius: (ctx) => (series.points[ctx.dataIndex]?.replies === 0 ? { topLeft: 4, topRight: 4 } : 0),
					borderSkipped: "bottom",
					maxBarThickness: 22,
					barPercentage: 0.72,
					categoryPercentage: 0.86,
				},
				{
					label: "留言",
					data: [],
					backgroundColor: theme.sky,
					hoverBackgroundColor: theme.skyHover,
					borderRadius: { topLeft: 4, topRight: 4 },
					borderSkipped: "bottom",
					maxBarThickness: 22,
					barPercentage: 0.72,
					categoryPercentage: 0.86,
				},
			],
		},
		options: {
			responsive: true,
			maintainAspectRatio: false,
			animation: false,
			interaction: { mode: "index", intersect: false },
			layout: { padding: { top: 6, right: 8, bottom: 0, left: 0 } },
			plugins: {
				legend: { display: false },
				hoverGuide: { mode: "band" },
				tooltip: {
					...baseTooltip(),
					callbacks: {
						title: (items) => series.points[items[0].dataIndex].tip,
						labelColor: (item) => ({
							borderColor: "transparent",
							backgroundColor: item.datasetIndex === 0 ? theme.coral : theme.sky,
							borderRadius: 2,
						}),
						label: (item) => {
							const unit = item.datasetIndex === 0 ? "篇" : "則";
							return ` ${item.dataset.label}：${fmt(item.parsed.y)} ${unit}`;
						},
						footer: (items) => {
							const p = series.points[items[0].dataIndex];
							const sum = p.posts + p.replies;
							return sum > 0 ? `合計 ${fmt(sum)} 筆互動` : "";
						},
					},
				},
			},
			scales: {
				x: {
					stacked: true,
					grid: { display: false },
					border: { display: false },
					ticks: {
						color: theme.soft,
						font: tickFont,
						maxTicksLimit: 7,
						maxRotation: 0,
						autoSkipPadding: 18,
						padding: 8,
					},
				},
				y: {
					stacked: true,
					beginAtZero: true,
					border: { display: false },
					grid: { color: theme.grid },
					ticks: {
						color: theme.soft,
						font: tickFont,
						precision: 0,
						maxTicksLimit: 5,
						padding: 10,
					},
				},
			},
		},
		plugins: [hoverGuide],
	});

	const usersSub = document.getElementById("users-sub");
	const activitySub = document.getElementById("activity-sub");
	const buttons = Array.from(document.querySelectorAll(".range-tabs button[data-range]"));

	function applyRange(key) {
		const next = ranges[key];
		if (!next?.points?.length) return;
		activeKey = key;
		series = next;

		const pts = series.points;
		const labels = pts.map((p) => p.label);
		const cumUsers = pts.map((p) => p.cumUsers);
		const posts = pts.map((p) => p.posts);
		const replies = pts.map((p) => p.replies);
		const maxUsers = Math.max(0, ...cumUsers);
		const maxActivity = Math.max(0, ...pts.map((p) => p.posts + p.replies));

		if (usersChart) {
			usersChart.data.labels = labels;
			usersChart.data.datasets[0].data = cumUsers;
			usersChart.options.scales.y.suggestedMax = Math.max(4, Math.ceil(maxUsers * 1.15));
			usersChart.update("none");
		}
		if (activityChart) {
			activityChart.data.labels = labels;
			activityChart.data.datasets[0].data = posts;
			activityChart.data.datasets[1].data = replies;
			activityChart.options.scales.y.suggestedMax = Math.max(4, Math.ceil(maxActivity * 1.15));
			activityChart.update("none");
		}

		const title = rangeTitles[key] || "";
		if (usersSub) {
			usersSub.textContent = key === "all"
				? `累計共 ${fmt(series.usersAdded)} 個帳號`
				: `${title}新增 ${fmt(series.usersAdded)} 個帳號`;
		}
		if (activitySub) {
			activitySub.textContent = key === "all"
				? `累計共 ${fmt(series.postsAdded)} 篇貼文・${fmt(series.repliesAdded)} 則留言`
				: `${title}新增 ${fmt(series.postsAdded)} 篇貼文・${fmt(series.repliesAdded)} 則留言`;
		}
		if (usersCanvas) {
			usersCanvas.setAttribute("aria-label", `${title}有效已驗證帳號數趨勢圖，${usersSub?.textContent || ""}。`);
		}
		if (activityCanvas) {
			activityCanvas.setAttribute("aria-label", `${title}公開貼文與留言數長條圖，${activitySub?.textContent || ""}。`);
		}
		for (const btn of buttons) {
			btn.setAttribute("aria-pressed", String(btn.dataset.range === key));
		}
	}

	for (const btn of buttons) {
		btn.addEventListener("click", () => applyRange(btn.dataset.range));
	}
	applyRange(activeKey);

	darkQuery.addEventListener("change", () => {
		theme = palette(darkQuery.matches);
		const tip = baseTooltip();
		if (usersChart) {
			const ds = usersChart.data.datasets[0];
			ds.pointBorderColor = theme.surface;
			ds.pointHoverBorderColor = theme.surface;
			applyCommonTheme(usersChart, { ...tip, displayColors: false });
		}
		if (activityChart) {
			const [postDs, replyDs] = activityChart.data.datasets;
			postDs.backgroundColor = theme.coral;
			postDs.hoverBackgroundColor = theme.coralHover;
			replyDs.backgroundColor = theme.sky;
			replyDs.hoverBackgroundColor = theme.skyHover;
			applyCommonTheme(activityChart, tip);
		}
	});

	function applyCommonTheme(chart, tip) {
		chart.options.scales.x.ticks.color = theme.soft;
		chart.options.scales.y.ticks.color = theme.soft;
		chart.options.scales.y.grid.color = theme.grid;
		Object.assign(chart.options.plugins.tooltip, tip);
		chart.update("none");
	}

	function palette(dark) {
		if (dark) {
			return {
				coral: "#e86a64",
				coralHover: "#f0807a",
				coralFillTop: "rgba(232, 106, 100, 0.28)",
				sky: "#5ca6d6",
				skyHover: "#74b6e0",
				surface: "#242426",
				soft: "#98989f",
				grid: "#2c2c2e",
				guide: "rgba(234, 234, 238, 0.22)",
				band: "rgba(234, 234, 238, 0.06)",
				tipBg: "#2c2c2e",
				tipTitle: "#aeaeb2",
				tipBody: "#f2f2f7",
				tipBorder: "rgba(255, 255, 255, 0.14)",
			};
		}
		return {
			coral: "#e86a64",
			coralHover: "#d65650",
			coralFillTop: "rgba(232, 106, 100, 0.20)",
			sky: "#519aca",
			skyHover: "#3d86b6",
			surface: "#ffffff",
			soft: "#636366",
			grid: "#ebebef",
			guide: "rgba(28, 28, 30, 0.16)",
			band: "rgba(28, 28, 30, 0.045)",
			tipBg: "#1c1c1e",
			tipTitle: "#c7c7cc",
			tipBody: "#ffffff",
			tipBorder: "rgba(255, 255, 255, 0.08)",
		};
	}
})();
