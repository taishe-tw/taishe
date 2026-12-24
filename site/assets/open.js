(() => {
	const dataEl = document.getElementById("open-data");
	if (!dataEl || typeof Chart === "undefined") return;

	let days;
	try {
		days = JSON.parse(dataEl.textContent || "[]");
	} catch {
		return;
	}
	if (!Array.isArray(days) || !days.length) return;

	const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");
	const fontFamily = '-apple-system, BlinkMacSystemFont, "PingFang TC", "Noto Sans TC", system-ui, sans-serif';
	const labels = days.map((d) => d.label);
	const cumUsers = days.map((d) => d.cumUsers);
	const posts = days.map((d) => d.posts);
	const replies = days.map((d) => d.replies);
	const maxUsers = Math.max(0, ...cumUsers);
	const maxActivity = Math.max(0, ...days.map((d) => d.posts + d.replies));
	const fmt = (n) => n.toLocaleString("zh-TW");
	const formatDate = (iso) => {
		const [y, m, d] = iso.split("-");
		return `${y} 年 ${Number(m)} 月 ${Number(d)} 日`;
	};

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
				const slot = (chartArea.right - chartArea.left) / days.length;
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
			labels,
			datasets: [{
				label: "累計帳號",
				data: cumUsers,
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
				pointRadius: (ctx) => (ctx.dataIndex === days.length - 1 ? 3.5 : 0),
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
						title: (items) => formatDate(days[items[0].dataIndex].date),
						label: (item) => `累計帳號：${fmt(item.parsed.y)} 個`,
						afterLabel: (item) => {
							const n = days[item.dataIndex].newUsers;
							return n > 0 ? `當日新增：+${fmt(n)} 個` : "當日新增：0 個";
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
					suggestedMax: Math.max(4, Math.ceil(maxUsers * 1.15)),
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
			labels,
			datasets: [
				{
					label: "貼文",
					data: posts,
					backgroundColor: theme.coral,
					hoverBackgroundColor: theme.coralHover,
					borderRadius: (ctx) => (replies[ctx.dataIndex] === 0 ? { topLeft: 4, topRight: 4 } : 0),
					borderSkipped: "bottom",
					maxBarThickness: 16,
					barPercentage: 0.72,
					categoryPercentage: 0.86,
				},
				{
					label: "留言",
					data: replies,
					backgroundColor: theme.sky,
					hoverBackgroundColor: theme.skyHover,
					borderRadius: { topLeft: 4, topRight: 4 },
					borderSkipped: "bottom",
					maxBarThickness: 16,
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
						title: (items) => formatDate(days[items[0].dataIndex].date),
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
							const idx = items[0].dataIndex;
							const sum = posts[idx] + replies[idx];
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
					suggestedMax: Math.max(4, Math.ceil(maxActivity * 1.15)),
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
