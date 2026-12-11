import { Component } from "react";

export default class AppErrorBoundary extends Component {
  constructor(props) {
    super(props);
    this.state = { hasError: false };
  }

  static getDerivedStateFromError() {
    return { hasError: true };
  }

  componentDidCatch(error, info) {
    console.error("Threavise render error:", error, info?.componentStack || "");
  }

  render() {
    if (this.state.hasError) {
      return <main role="alert" className="app-render-error">
        <section className="app-render-error-card">
          <h1>Threavise could not display this page</h1>
          <p>Your data has not been deleted. A display error occurred while loading this view.</p>
          <button type="button" onClick={() => this.setState({ hasError: false })}>Try again</button>
        </section>
      </main>;
    }
    return this.props.children;
  }
}
