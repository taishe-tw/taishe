(() => {
	if (location.hash) return;
	const nav = performance.getEntriesByType("navigation")[0];
	if (nav && nav.type === "back_forward") return;
	if (window.scrollY > 0) return;
	const el = document.getElementById("focus");
	if (!el) return;
	el.scrollIntoView({ block: "start", behavior: "instant" });
})();
