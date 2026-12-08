export default function Panel({
  title,
  meta,
  actions,
  children,
  className = "",
  bodyClassName = "",
}) {
  return (
    <section className={`panel min-w-0 ${className}`}>
      {(title || meta || actions) && (
        <header className="panel-head">
          <div className="flex min-w-0 items-center gap-2">
            <span className="h-1.5 w-1.5 shrink-0 bg-accent" />
            {title && <h2 className="panel-title truncate">{title}</h2>}
            {meta && <span className="panel-sub truncate">{meta}</span>}
          </div>
          {actions && <div className="flex shrink-0 items-center gap-2">{actions}</div>}
        </header>
      )}
      <div className={bodyClassName}>{children}</div>
    </section>
  );
}
