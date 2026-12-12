package it.hackerinside.etk.GUI.icons;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Path2D;
import java.awt.geom.RoundRectangle2D;

import javax.swing.Icon;

/** Large warning triangle with an exclamation mark, drawn with Java2D (scales, theme independent). */
public class WarningIcon implements Icon {
	private final int size;
	private final Color color;

	public WarningIcon(int size, Color color) {
		this.size = size;
		this.color = color;
	}

	@Override public int getIconWidth()  { return size; }
	@Override public int getIconHeight() { return size; }

	@Override
	public void paintIcon(Component c, Graphics g0, int x, int y) {
		Graphics2D g = (Graphics2D) g0.create();
		g.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
		g.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
		g.translate(x, y);

		float s = size;
		float pad = s * 0.06f;
		Path2D tri = new Path2D.Float();
		tri.moveTo(s / 2f, pad);
		tri.lineTo(s - pad, s - pad);
		tri.lineTo(pad, s - pad);
		tri.closePath();

		g.setColor(color);
		g.fill(tri);
		g.setColor(color.darker());
		g.setStroke(new BasicStroke(s * 0.04f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
		g.draw(tri);

		// exclamation mark
		g.setColor(new Color(0x2B2B2B));
		float bw = s * 0.11f;
		g.fill(new RoundRectangle2D.Float(s / 2f - bw / 2, s * 0.34f, bw, s * 0.30f, bw, bw));
		g.fill(new Ellipse2D.Float(s / 2f - bw / 2, s * 0.69f, bw, bw));

		g.dispose();
	}
}
